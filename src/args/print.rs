//! What `--print-output-format`, `--print-sysroot` and `--verbose` print,
//! as GNU ld prints it.
//!
//! The parser returns a [`PrintRequest`] in
//! [`ParseOutcome::Print`](super::ParseOutcome::Print); the caller (the
//! `qld` binary) writes [`PrintRequest::text`] to standard output and then
//! links, or exits successfully when there is nothing to link. The library
//! itself prints nothing.
//!
//! - `--print-sysroot` prints the sysroot and exits as soon as GNU ld
//!   reads the option, whatever follows; the sysroot is the last
//!   `--sysroot=DIR` anywhere on the (response-file-expanded) command line,
//!   since GNU ld scans for it before parsing (`sysroot_text`).
//! - `--print-output-format` prints the BFD name of the output format once
//!   the command line is parsed, and then links if there are inputs, or
//!   exits successfully if there are none ([`output_format_name`],
//!   [`PrintRequest::text`] for `OUTPUT_FORMAT` in a `-T` script).
//! - `--verbose` prints the version, the emulations and the linker script
//!   in use — the `-T` script, or the built-in layout of the selected
//!   emulation written as a script
//!   ([`crate::elf::default_script`]) — and then links if there are inputs.

use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::script::{CommandKind, FsReader, Script, ScriptReader, parse_script};
use crate::target::{Architecture, BinaryFormat, Endianness, OperatingSystem, Target};

use super::emulation;
use super::options::{InputKind, LinkOptions, OutputFormat};
use super::parse::Parsed;
use super::response::FileReader;

/// The line GNU ld draws above and below the script `--verbose` prints.
const RULE: &str = "==================================================";

/// What a command line asked to be printed, and the link to run after it.
///
/// Returned in [`ParseOutcome::Print`](super::ParseOutcome::Print) for
/// `--print-sysroot`, `--print-output-format` and `--verbose`.
#[derive(Clone, Debug)]
pub struct PrintRequest {
    /// `--print-sysroot`: the text, which is all there is to print.
    sysroot: Option<Vec<u8>>,
    /// `--print-output-format`.
    output_format: bool,
    /// The parsed command line.
    parsed: Box<Parsed>,
    /// Whether the command line names files to link.
    links: bool,
    /// `-T` scripts that only name a PE output format, which the parser
    /// applied ([`ScriptFormat`]).
    consumed: Vec<PathBuf>,
}

impl PrintRequest {
    /// `--print-output-format` and/or `--verbose` (in `options`).
    pub(crate) fn new(parsed: Parsed, output_format: bool, links: bool) -> Self {
        Self {
            sysroot: None,
            output_format,
            parsed: Box::new(parsed),
            links,
            consumed: Vec::new(),
        }
    }

    /// `--print-sysroot`, which prints `text` and never links.
    pub(crate) fn sysroot(text: Vec<u8>) -> Self {
        Self {
            sysroot: Some(text),
            output_format: false,
            parsed: Box::default(),
            links: false,
            consumed: Vec::new(),
        }
    }

    /// The options of the link that follows the printing (those parsed so
    /// far, for `--print-sysroot`).
    #[must_use]
    pub fn options(&self) -> &LinkOptions {
        &self.parsed.options
    }

    /// The options, to change before [`text`](Self::text) reads `-T`
    /// scripts through them (an
    /// [`input_provider`](LinkOptions::input_provider), say).
    pub fn options_mut(&mut self) -> &mut LinkOptions {
        &mut self.parsed.options
    }

    /// The link to perform after printing, with the warnings parsing found,
    /// or `None` when the command line only asked for information:
    /// `--print-sysroot`, or no input files.
    #[must_use]
    pub fn into_link(mut self) -> Option<Box<Parsed>> {
        // Scripts whose `OUTPUT_FORMAT` chose a PE target have said all
        // they had to say; they were kept until now to be printed.
        let consumed = std::mem::take(&mut self.consumed);
        drop_scripts(&mut self.parsed.options, &consumed);
        self.links.then_some(self.parsed)
    }

    /// Records the scripts [`into_link`](Self::into_link) removes.
    pub(crate) fn consume_scripts(&mut self, scripts: Vec<PathBuf>) {
        self.consumed = scripts;
    }

    /// The bytes to write to standard output.
    ///
    /// `--verbose` gives the version line, the emulations and the linker
    /// script in use between two lines of `=`; `--print-output-format`
    /// the output format's BFD name on a line; `--print-sysroot` the
    /// sysroot on a line, or nothing when there is none.
    ///
    /// This reads the `-T` scripts of the command line (and
    /// `--default-script`): the output format is the first
    /// `OUTPUT_FORMAT` they give unless `--oformat` names one, and
    /// `--verbose` shows the last script in place of the built-in one.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] for a script that does not exist, [`Error::Io`]
    /// for one that cannot be read and [`Error::Script`] for one that
    /// cannot be parsed, as the link would report them.
    pub fn text(&self) -> Result<Vec<u8>> {
        if let Some(sysroot) = &self.sysroot {
            return Ok(sysroot.clone());
        }
        let options = &self.parsed.options;
        let scripts = read_scripts(options)?;
        let mut resolved;
        let options = if options.target.is_none() {
            resolved = options.clone();
            resolved.target = crate::elf::inputs::infer_target(options).or_else(|| {
                scripts
                    .iter()
                    .flat_map(|file| &file.script.commands)
                    .find_map(|command| match &command.kind {
                        CommandKind::OutputArch(name) => crate::elf::target::from_arch(name),
                        _ => None,
                    })
            });
            &resolved
        } else {
            options
        };
        let mut text = Vec::new();
        if options.verbose {
            text.extend_from_slice(crate::version_line().as_bytes());
            text.extend_from_slice(b"\n  Supported emulations:\n");
            for (name, _) in emulation::EMULATIONS {
                text.extend_from_slice(format!("   {name}\n").as_bytes());
            }
            if let Some(script) = scripts.last() {
                text.extend_from_slice(
                    format!(
                        "using external linker script: {}\n{RULE}\n",
                        script.path.display()
                    )
                    .as_bytes(),
                );
                text.extend_from_slice(&script.data);
                text.extend_from_slice(format!("\n{RULE}\n").as_bytes());
            } else if let Some(script) = crate::elf::default_script::for_options(options) {
                text.extend_from_slice(
                    format!("using internal linker script:\n{RULE}\n{script}\n{RULE}\n").as_bytes(),
                );
            }
        }
        if self.output_format {
            let name = match (
                &options.output_format,
                scripts.iter().find_map(|file| {
                    script_output_format(options, std::slice::from_ref(&file.script))
                }),
            ) {
                (None, Some(format)) => format.name().to_owned(),
                _ => output_format_name(options),
            };
            text.extend_from_slice(name.as_bytes());
            text.push(b'\n');
        }
        Ok(text)
    }
}

/// A `-T` script (or `--default-script`) of the command line.
struct ScriptFile {
    /// Where it was found.
    path: PathBuf,
    /// Its text.
    data: Vec<u8>,
    /// Its commands.
    script: Script,
}

/// Reads the scripts the command line names with `-T`, in order, then
/// `--default-script`, looked up as the link looks them up.
fn read_scripts(options: &LinkOptions) -> Result<Vec<ScriptFile>> {
    let named: Vec<&Path> = options
        .inputs
        .iter()
        .filter_map(|input| match &input.kind {
            InputKind::Script(path) => Some(path.as_path()),
            _ => None,
        })
        .chain(options.default_script.as_deref())
        .collect();
    if named.is_empty() {
        return Ok(Vec::new());
    }
    let fs = crate::input::FileTable::for_link(options);
    let search = crate::input::SearchContext {
        search_paths: &options.search_paths,
        sysroot: options.sysroot.as_deref(),
        naming: crate::input::LibraryNaming::Elf,
        fs: &fs,
    };
    let mut scripts = Vec::with_capacity(named.len());
    for name in named {
        let path = search.find_script(name).ok_or_else(|| {
            Error::NotFound(format!("cannot open linker script file {}", name.display()))
        })?;
        let data = match options.input_provider.as_ref().and_then(|p| p.read(&path)) {
            Some(data) => data.to_vec(),
            None => std::fs::read(&path).map_err(|e| Error::io(&path, e))?,
        };
        let mut includes = FsReader {
            search_dirs: options.search_paths.clone(),
        };
        let script =
            parse_script(&data, &path, &mut includes).map_err(|e| Error::Script(Box::new(e)))?;
        scripts.push(ScriptFile { path, data, script });
    }
    Ok(scripts)
}

/// The output format the scripts select: the first `OUTPUT_FORMAT`, as in
/// GNU ld, where a later one does not replace it. Of its three-name form,
/// `-EB` and `-EL` pick the big- or little-endian name.
fn script_output_format(options: &LinkOptions, scripts: &[Script]) -> Option<OutputFormat> {
    scripts
        .iter()
        .flat_map(|script| &script.commands)
        .find_map(|command| match &command.kind {
            CommandKind::OutputFormat {
                default,
                big,
                little,
            } => {
                let chosen = match options.endian {
                    Some(Endianness::Big) => big.as_ref().unwrap_or(default),
                    Some(Endianness::Little) => little.as_ref().unwrap_or(default),
                    None => default,
                };
                Some(OutputFormat::from_name(&String::from_utf8_lossy(chosen)))
            }
            _ => None,
        })
}

/// What the `-T` scripts of a command line say about the output format.
pub(crate) struct ScriptFormat {
    /// The first `OUTPUT_FORMAT`.
    pub(crate) format: OutputFormat,
    /// The scripts (as `-T` names them) that hold nothing but
    /// `OUTPUT_FORMAT` and `OUTPUT_ARCH` commands.
    pub(crate) format_only: Vec<PathBuf>,
}

/// Reads the `-T` scripts of `options` through `reader`, as the parser
/// does to see whether an `OUTPUT_FORMAT` selects another kind of output
/// than the default (GNU ld reads a `-T` script when it meets the option).
///
/// A script is looked for under its name, then in the `-L` directories.
/// `None` when no script names a format, and when one cannot be found,
/// read or parsed: the link reports that.
pub(crate) fn script_format(
    options: &LinkOptions,
    reader: &dyn FileReader,
) -> Option<ScriptFormat> {
    let mut format = None;
    let mut format_only = Vec::new();
    for input in &options.inputs {
        let InputKind::Script(name) = &input.kind else {
            continue;
        };
        let mut candidates = vec![name.clone()];
        if name.is_relative() {
            candidates.extend(options.search_paths.iter().map(|dir| dir.join(name)));
        }
        let (path, data) = candidates
            .into_iter()
            .find_map(|path| reader.read_file(&path).ok().map(|data| (path, data)))?;
        let mut includes = IncludesThrough {
            reader,
            search_dirs: &options.search_paths,
        };
        let script = parse_script(&data, &path, &mut includes).ok()?;
        if format.is_none() {
            format = script_output_format(options, std::slice::from_ref(&script));
        }
        if !script.commands.is_empty()
            && script.commands.iter().all(|command| {
                matches!(
                    command.kind,
                    CommandKind::OutputFormat { .. } | CommandKind::OutputArch(_)
                )
            })
        {
            format_only.push(name.clone());
        }
    }
    Some(ScriptFormat {
        format: format?,
        format_only,
    })
}

/// Removes the `-T` scripts named `scripts` from the inputs of `options`.
pub(crate) fn drop_scripts(options: &mut LinkOptions, scripts: &[PathBuf]) {
    if scripts.is_empty() {
        return;
    }
    options
        .inputs
        .retain(|input| !matches!(&input.kind, InputKind::Script(path) if scripts.contains(path)));
}

/// `INCLUDE` files read through the parser's [`FileReader`]: the name as
/// written, then in the `-L` directories.
struct IncludesThrough<'r> {
    reader: &'r dyn FileReader,
    search_dirs: &'r [PathBuf],
}

impl ScriptReader for IncludesThrough<'_> {
    fn read_include(&mut self, name: &[u8], _from: &Path) -> std::io::Result<(PathBuf, Vec<u8>)> {
        let name = super::response::bytes_to_path(name);
        let mut candidates = vec![name.clone()];
        if name.is_relative() {
            candidates.extend(self.search_dirs.iter().map(|dir| dir.join(&name)));
        }
        let mut last_error = None;
        for candidate in candidates {
            match self.reader.read_file(&candidate) {
                Ok(data) => return Ok((candidate, data)),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound)))
    }
}

/// What `--print-sysroot` prints for the expanded command line `args`
/// (without `argv[0]`): the last `--sysroot=DIR` and a newline, or nothing
/// at all when there is none, as a GNU ld configured without a sysroot.
///
/// Like GNU ld's `get_sysroot`, only the `--sysroot=DIR` spelling counts.
#[must_use]
pub(crate) fn sysroot_text(args: &[Vec<u8>]) -> Vec<u8> {
    let Some(sysroot) = args
        .iter()
        .rev()
        .find_map(|arg| arg.strip_prefix(b"--sysroot="))
    else {
        return Vec::new();
    };
    if sysroot.is_empty() {
        return Vec::new();
    }
    let mut text = sysroot.to_vec();
    text.push(b'\n');
    text
}

/// What `--print-output-format` prints (without the newline): the
/// `--oformat` name if one was given, else the BFD target name of the `-m`
/// emulation (with `-EB`/`-EL` picking the byte order of a bi-endian
/// architecture), else that of the default target.
///
/// An `OUTPUT_FORMAT` in a `-T` script, which GNU ld also reports, is not
/// known until the script is read, so it is not seen here:
/// [`PrintRequest::text`] reads the scripts.
#[must_use]
pub fn output_format_name(options: &LinkOptions) -> String {
    if let Some(format) = &options.output_format {
        return format.name().to_owned();
    }
    let mut target = options
        .target
        .unwrap_or_else(crate::elf::target::default_target);
    if let Some(endian) = options.endian
        && bi_endian(target.arch)
    {
        target.endian = endian;
    }
    bfd_target_name(target).to_owned()
}

/// Whether `-EB`/`-EL` select the byte order on `arch`, as they do for
/// GNU ld's bi-endian targets; elsewhere they are ignored.
pub(crate) fn bi_endian(arch: Architecture) -> bool {
    matches!(
        arch,
        Architecture::Aarch64
            | Architecture::Arm
            | Architecture::Riscv64
            | Architecture::Riscv32
            | Architecture::PowerPc64
    )
}

/// BFD's name for the default output format of `target`
/// (`elf64-x86-64`, `pei-i386`, …).
#[must_use]
pub fn bfd_target_name(target: Target) -> &'static str {
    use Architecture as A;
    let big = target.endian == Endianness::Big;
    match target.format {
        BinaryFormat::Pe => match target.arch {
            A::X86 => "pei-i386",
            A::Aarch64 => "pei-aarch64-little",
            A::Arm => "pei-arm-little",
            _ => "pei-x86-64",
        },
        BinaryFormat::MachO => match target.arch {
            A::Aarch64 => "mach-o-arm64",
            _ => "mach-o-x86-64",
        },
        BinaryFormat::Binary => "binary",
        BinaryFormat::Hunk => "amiga",
        BinaryFormat::Elf => match target.arch {
            A::X86_64 => "elf64-x86-64",
            A::X86_64X32 => "elf32-x86-64",
            A::X86 if target.os == OperatingSystem::None => "elf32-iamcu",
            A::X86 => "elf32-i386",
            A::Aarch64 if big => "elf64-bigaarch64",
            A::Aarch64 => "elf64-littleaarch64",
            A::Arm if big => "elf32-bigarm",
            A::Arm => "elf32-littlearm",
            A::Riscv64 if big => "elf64-bigriscv",
            A::Riscv64 => "elf64-littleriscv",
            A::Riscv32 if big => "elf32-bigriscv",
            A::Riscv32 => "elf32-littleriscv",
            A::PowerPc64 if big => "elf64-powerpc",
            A::PowerPc64 => "elf64-powerpcle",
            A::LoongArch64 => "elf64-loongarch",
            A::S390x => "elf64-s390",
            A::M68k => "elf32-m68k",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::emulation;
    use crate::args::options::OutputFormat;

    fn args(list: &[&str]) -> Vec<Vec<u8>> {
        list.iter().map(|a| a.as_bytes().to_vec()).collect()
    }

    /// `ld.bfd --print-sysroot` (GNU ld 2.46, no configured sysroot).
    #[test]
    fn sysroot_as_gnu_ld_prints_it() {
        assert_eq!(sysroot_text(&args(&["--print-sysroot"])), b"");
        assert_eq!(
            sysroot_text(&args(&["--sysroot=/foo", "--print-sysroot"])),
            b"/foo\n"
        );
        // Found before parsing: a later one counts too, the last one wins.
        assert_eq!(
            sysroot_text(&args(&["--sysroot=/a", "--print-sysroot", "--sysroot=/b"])),
            b"/b\n"
        );
        assert_eq!(
            sysroot_text(&args(&["--sysroot", "/a", "--print-sysroot"])),
            b""
        );
    }

    /// `ld.bfd --print-output-format` with the same options (GNU ld 2.46
    /// for x86-64, `aarch64-unknown-linux-gnu-ld`, the MinGW linkers).
    #[test]
    fn output_formats_as_gnu_ld_prints_them() {
        let name = |emulation: &str, endian: Option<Endianness>| {
            let mut options = LinkOptions::new();
            options.target = emulation::lookup(emulation);
            options.endian = endian;
            output_format_name(&options)
        };
        assert_eq!(name("elf_x86_64", None), "elf64-x86-64");
        assert_eq!(name("elf_i386", None), "elf32-i386");
        assert_eq!(name("elf32_x86_64", None), "elf32-x86-64");
        assert_eq!(name("elf_iamcu", None), "elf32-iamcu");
        assert_eq!(name("elf_x86_64", Some(Endianness::Big)), "elf64-x86-64");
        assert_eq!(name("aarch64linux", None), "elf64-littleaarch64");
        assert_eq!(
            name("aarch64linux", Some(Endianness::Big)),
            "elf64-bigaarch64"
        );
        assert_eq!(name("i386pep", None), "pei-x86-64");
        assert_eq!(name("i386pe", None), "pei-i386");

        let mut options = LinkOptions::new();
        options.output_format = Some(OutputFormat::Binary);
        assert_eq!(output_format_name(&options), "binary");
    }
}
