//! AmigaOS Hunk backend: Motorola 68000 load files (`--oformat amigahunk`).
//!
//! See `docs/formats.md`.
//!
//! A Hunk load file is what AmigaDOS executes. It has no headers beyond a
//! table of hunk sizes, no segments and no dynamic linking: the loader
//! allocates one block of memory per hunk, wherever it can, copies the
//! contents in and adds each hunk's address to the longwords a relocation
//! block names. Execution starts at offset 0 of the first hunk.
//!
//! # How the link runs
//!
//! Inputs are ELF m68k relocatable objects, which vasm writes with
//! `-Felf` and GNU `as` with `--m68k`. qld links them with the ELF
//! backend — the same resolution, archives, `--gc-sections`, section
//! placement and relocation — and [`write::render`] then cuts the image
//! the ELF writer produced into hunks, exactly as [`crate::elf::rawout`]
//! cuts it into `--oformat binary` pieces. Nothing about the Hunk format
//! reaches the ELF pipeline; the one hook is in
//! [`crate::elf::write::write`].
//!
//! `-r` goes the other way around: the ELF backend writes a relocatable
//! object in memory, and [`unit::render`] turns it into a Hunk object file.
//! Hunk object files and libraries are inputs too: the file table converts
//! them to ELF as it loads them ([`object::convert`]).
//!
//! # Hunks
//!
//! Without a linker script every input section name gets a hunk of its own,
//! as with vlink ([`crate::elf::rules::RuleSet::by_name`]); with one, every
//! output section does. [`memory`] says which memory a hunk asks for.
//! The exception is small data, which is one hunk whatever its sections are
//! called ([`small_data`]).
//!
//! # Scope
//!
//! Executables and object files with absolute, PC-relative and
//! base-relative ("small data") relocations. Not supported: resident
//! programs, which need a relocation table of their own for their small
//! data, and overlays, for which there is no option or script syntax to
//! follow.

pub mod format;
pub mod memory;
pub mod object;
pub mod small_data;
pub mod unit;
pub mod write;

use crate::args::{LinkOptions, OutputBuffer, OutputKind};
use crate::diag::DiagnosticSink;
use crate::error::{Error, Result};
use crate::target::{Architecture, BinaryFormat, Endianness, PointerWidth};

/// The `--oformat` name of a Hunk load file, as vlink's `-b` flag spells
/// its target.
pub const FORMAT_NAME: &str = "amigahunk";

/// Whether this link writes a Hunk load file: its target says so, or
/// `--oformat amigahunk` does.
#[must_use]
pub fn wanted(options: &LinkOptions) -> bool {
    options
        .target
        .is_some_and(|target| target.format == BinaryFormat::Hunk)
        || options
            .output_format
            .as_ref()
            .is_some_and(|format| format.name() == FORMAT_NAME)
}

/// Links an AmigaOS Hunk output described by `options`.
///
/// Called by [`crate::link`] when the target format is
/// [`BinaryFormat::Hunk`]. The link itself runs in the ELF backend; this
/// only settles the options a load file implies and hands over.
///
/// # Errors
///
/// [`Error::Unimplemented`] for output kinds a load file cannot hold
/// (shared objects and PIEs), and anything
/// the ELF driver (`elf::link`) returns.
pub(crate) fn link(options: &LinkOptions, diagnostics: &dyn DiagnosticSink) -> Result<()> {
    let mut options = options.clone();
    match options.kind {
        OutputKind::Executable | OutputKind::StaticExecutable => {
            options.kind = OutputKind::StaticExecutable;
        }
        OutputKind::Relocatable => {}
        kind => {
            return Err(Error::Unimplemented(format!(
                "{kind:?} output in the AmigaOS Hunk format, which has no dynamic linking"
            )));
        }
    }
    let target = options.target.get_or_insert(crate::target::Target {
        format: BinaryFormat::Hunk,
        arch: Architecture::M68k,
        endian: Endianness::Big,
        pointer_width: PointerWidth::Bits32,
        os: crate::target::OperatingSystem::None,
    });
    if target.arch != Architecture::M68k {
        return Err(Error::Unimplemented(format!(
            "AmigaOS Hunk output for {:?}: the format is m68k's",
            target.arch
        )));
    }
    // The ELF backend picks its class and byte order from the target, and
    // `Arch::from_target` only knows big-endian m68k.
    target.endian = Endianness::Big;
    target.pointer_width = PointerWidth::Bits32;
    // Page alignment between output sections costs nothing here: each
    // hunk is one output section, and the space between two of them is
    // never written. `-n`/`-N` are left alone, because they also change
    // how much space `.bss` takes.
    crate::elf::link(&options, diagnostics)
}

/// The options of the ELF `-r` link that a Hunk object file is made from,
/// which writes to `elf`.
#[must_use]
pub(crate) fn object_options(options: &LinkOptions, elf: &OutputBuffer) -> LinkOptions {
    let mut out = options.clone();
    out.output_buffer = Some(elf.clone());
    // The link is complete when the Hunk file is.
    out.on_output_complete = None;
    out
}

/// Writes the Hunk object file `options` describe from the ELF object in
/// `elf`.
pub(crate) fn write_object(options: &LinkOptions, elf: &OutputBuffer) -> Result<()> {
    let elf = elf
        .take()
        .ok_or_else(|| Error::Internal("no ELF object to write as a Hunk one".into()))?;
    if crate::input::identify(&elf).architecture() != Some(Architecture::M68k) {
        return Err(Error::Unimplemented(
            "AmigaOS Hunk output for another architecture than m68k".into(),
        ));
    }
    let path = options.output_path();
    let bytes = unit::render(&elf, &path, &options.hunk_attributes)?;
    let size = u64::try_from(bytes.len())
        .map_err(|_| Error::Limit("Hunk output larger than the address space".into()))?;
    let mut output = crate::output::OutputOptions::for_link(options);
    output.mode = crate::output::FileMode::Regular;
    let mut out = crate::output::OutputFile::create(&path, size, &output)?;
    out.write_at(0, &bytes)?;
    out.finish()?;
    options.report_output(size);
    options.output_complete();
    Ok(())
}

/// Refuses an ELF `-r` output with base-relative fields of a Hunk object:
/// their relocations have no ELF number.
pub(crate) fn check_elf_output<F: crate::elf::read::ElfFormat>(
    options: &LinkOptions,
    files: &[crate::elf::inputs::ElfInput<'_, F>],
) -> Result<()> {
    if wanted(options) {
        return Ok(());
    }
    for file in files {
        let (Some(input), Some(object)) = (file.file, &file.object) else {
            continue;
        };
        if !input.is_converted() {
            continue;
        }
        for section in object.elf.relocation_sections() {
            let section = section?;
            let base_relative = (0..section.relocations.len())
                .filter_map(|i| section.relocations.get(i))
                .any(|r| small_data::is_base_relative(r.r_type));
            if base_relative {
                return Err(Error::Unimplemented(format!(
                    "{}: base-relative relocations of a Hunk object in an ELF output",
                    file.display()
                )));
            }
        }
    }
    Ok(())
}
