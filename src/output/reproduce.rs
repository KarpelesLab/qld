//! GNU-flavor reproducers. Only requested links retain a copy of each
//! opened input. File names inside the archive are generated locally, so
//! absolute paths, parent directories and duplicate basenames are harmless.
//! The response file maps the original logical names to those copies.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::{FileMode, OutputFile, OutputOptions};
use crate::args::LinkOptions;
use crate::args::response::Quoting;
use crate::error::{Error, Result};

type Inputs = BTreeMap<PathBuf, Box<[u8]>>;

/// One recording per invocation, including links made from reused options.
/// Taking the map prevents a second attempt if publishing the tar fails.
pub(crate) struct Capture(Mutex<Option<Inputs>>);

impl std::fmt::Debug for Capture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Capture { .. }")
    }
}

impl Capture {
    pub(crate) fn new() -> Self {
        Self(Mutex::new(Some(Inputs::new())))
    }

    pub(crate) fn record(&self, name: &Path, bytes: &[u8]) {
        let mut files = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(files) = files.as_mut()
            && !files.contains_key(name)
        {
            files.insert(name.to_path_buf(), bytes.into());
        }
    }
}

/// One response-file argument in the host's default quoting convention.
fn quote(out: &mut Vec<u8>, word: &[u8], style: Quoting) {
    out.push(b'"');
    let mut slashes = 0usize;
    for &b in word {
        if b == b'\\' {
            slashes = slashes.saturating_add(1);
        } else {
            if style == Quoting::Gnu || b == b'"' {
                out.extend(std::iter::repeat_n(b'\\', slashes));
            }
            slashes = 0;
            if b == b'"' {
                out.push(b'\\');
            }
        }
        out.push(b);
    }
    out.extend(std::iter::repeat_n(b'\\', slashes));
    out.extend(b"\"\n");
}

/// Fixed length and portable alphabet for a ustar name. An ordinal makes
/// duplicate leaf names and truncated names distinct.
fn member(i: usize, path: &Path) -> String {
    let leaf = path.file_name().unwrap_or_default().as_encoded_bytes();
    let mut name = format!("inputs/{i:08}-");
    for &b in leaf.iter().take(60) {
        name.push(if b.is_ascii_alphanumeric() || b"._-".contains(&b) {
            char::from(b)
        } else {
            '_'
        });
    }
    name
}

fn response(options: &LinkOptions, files: &Inputs) -> Result<Vec<u8>> {
    let args = options.reproduce_args.as_deref().ok_or_else(|| {
        Error::Option("--reproduce needs a command line parsed by parse_gnu".into())
    })?;
    let mut out = Vec::new();
    let output = options.output_path();
    let leaf = output.file_name().unwrap_or_default().as_encoded_bytes();
    let leaf = match leaf {
        b"" | b"inputs" | b"response.txt" | b"version.txt" | [b'@', ..] => b"a.out",
        _ => leaf,
    };
    let mut emit = |arg: &[u8]| quote(&mut out, arg, Quoting::host_default());
    emit(b"-o");
    emit(leaf);
    for (i, name) in files.keys().enumerate() {
        let path = name.as_os_str().as_encoded_bytes();
        if path.contains(&b'=') {
            return Err(Error::Option(format!(
                "--reproduce cannot map an '=' in input path {}",
                name.display()
            )));
        }
        let mut word = b"--remap-inputs=".to_vec();
        if path.iter().any(|b| matches!(b, b'*' | b'?' | b'[')) {
            for &b in path {
                if matches!(b, b'*' | b'?' | b'[' | b'\\') {
                    word.push(b'\\');
                }
                word.push(b);
            }
        } else {
            word.extend(path);
        }
        word.push(b'=');
        word.extend(member(i, name).as_bytes());
        emit(&word);
    }
    // Random shuffles get a concrete seed during input preparation.
    // Store all the rules together in their original relative order.
    for (pattern, seed) in &options.shuffle_sections {
        let signed = if *seed == u32::MAX {
            -1
        } else {
            i64::from(*seed)
        };
        emit(format!("--shuffle-sections={pattern}={signed}").as_bytes());
    }
    for arg in args {
        emit(arg);
    }
    Ok(out)
}

fn limit() -> Error {
    Error::Limit("reproducer tar size".into())
}

fn block_size(bytes: &[u8]) -> Result<u64> {
    let len = u64::try_from(bytes.len()).map_err(|_| limit())?;
    len.checked_next_multiple_of(512)
        .and_then(|size| size.checked_add(512))
        .ok_or_else(limit)
}

/// POSIX ustar with fixed mode, owner and timestamp. Only regular files.
fn header(name: &str, size: usize) -> Result<[u8; 512]> {
    let mut h = [0; 512];
    let name = format!("repro/{name}");
    if name.len() > 100 || size as u64 > 0o77_777_777_777 {
        return Err(limit());
    }
    h.get_mut(..name.len())
        .ok_or_else(limit)?
        .copy_from_slice(name.as_bytes());
    h[100..108].copy_from_slice(b"0000600\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
    h[136..147].fill(b'0');
    h[148..156].fill(b' ');
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    let sum: u32 = h.iter().copied().map(u32::from).sum();
    h[148..154].copy_from_slice(format!("{sum:06o}").as_bytes());
    h[154] = 0;
    Ok(h)
}

/// Normalize the parent even for an output which does not yet exist.
/// Canonicalizing just the whole path would miss e.g. out and ./out.
fn destination(path: &Path) -> PathBuf {
    if let Ok(real) = path.canonicalize() {
        return real;
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    match (parent.canonicalize(), path.file_name()) {
        (Ok(dir), Some(name)) => dir.join(name),
        _ => path.to_owned(),
    }
}

fn conflict(path: &Path) -> Error {
    Error::Option(format!(
        "--reproduce path {} conflicts with an input or output",
        path.display()
    ))
}

/// Reject clashes before writing any of the side files.
pub(crate) fn check_outputs(options: &LinkOptions, path: &Path) -> Result<()> {
    let archive = destination(path);
    let output = options.output_path();
    let debug = crate::elf::separate_debug::debug_path(options);
    let trace = options.time_trace.as_ref().map(|t| {
        t.path.clone().unwrap_or_else(|| {
            let mut name = output.as_os_str().to_owned();
            name.push(".time-trace");
            name.into()
        })
    });
    let paths = [
        Some(&output),
        debug.as_ref(),
        trace.as_ref(),
        options.map_file.as_ref(),
        options.dependency_file.as_ref(),
        options.why_extract.as_ref(),
        options.print_archive_stats.as_ref(),
        options.print_symbol_counts.as_ref(),
        options.print_symbol_order.as_ref(),
        options.pe.out_implib.as_ref(),
        options.pe.output_def.as_ref(),
        options.pe.base_file.as_ref(),
    ];
    if paths
        .into_iter()
        .flatten()
        .chain(&options.remap_inputs_files)
        .any(|p| destination(p) == archive)
    {
        return Err(conflict(path));
    }
    Ok(())
}

/// Publish before the main output, or after a failed link with the files
/// read up to that point. A failed capture leaves no half-written archive.
pub(crate) fn write(options: &LinkOptions) -> Result<()> {
    let Some(path) = &options.reproduce else {
        return Ok(());
    };
    let Some(capture) = options
        .input_paths
        .as_ref()
        .and_then(|p| p.capture.as_ref())
    else {
        return Ok(());
    };
    let Some(files) = capture.0.lock().unwrap_or_else(|e| e.into_inner()).take() else {
        return Ok(());
    };
    if let Ok(archive) = path.canonicalize()
        && files.keys().any(|p| {
            options
                .input_path(p)
                .canonicalize()
                .is_ok_and(|real| real == archive)
        })
    {
        return Err(conflict(path));
    }
    let command = response(options, &files)?;
    let version = format!("{}\n", crate::version_line());
    let entries = [
        ("response.txt".to_owned(), command.as_slice()),
        ("version.txt".to_owned(), version.as_bytes()),
    ]
    .into_iter()
    .chain(
        files
            .iter()
            .enumerate()
            .map(|(i, (name, data))| (member(i, name), data.as_ref())),
    );
    let size = entries.clone().try_fold(1024u64, |offset, (_, data)| {
        offset.checked_add(block_size(data)?).ok_or_else(limit)
    })?;
    let opts = OutputOptions {
        mode: FileMode::Exact(0o600),
        cancel: options.cancel.clone(),
        ..OutputOptions::default()
    };
    let mut tar = OutputFile::create(path, size, &opts)?;
    let mut offset = 0u64;
    for (name, bytes) in entries {
        options.check_cancelled()?;
        tar.write_at(offset, &header(&name, bytes.len())?)?;
        tar.write_at(offset.checked_add(512).ok_or_else(limit)?, bytes)?;
        offset = offset.checked_add(block_size(bytes)?).ok_or_else(limit)?;
    }
    // OutputFile guarantees zeroed gaps, including padding and the two
    // terminating zero blocks.
    tar.finish()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::response::{Quoting, tokenize};

    #[test]
    fn quoting_round_trips() {
        let words: &[&[u8]] = &[
            b"",
            b"dir/it's a file",
            b"back\\slash\\",
            b"a\\\"b",
            b"a\"b",
            b"\t --flag",
        ];
        for style in [Quoting::Gnu, Quoting::Windows] {
            let mut buf = Vec::new();
            for word in words {
                quote(&mut buf, word, style);
            }
            assert_eq!(tokenize(&buf, style), words);
        }
    }
}
