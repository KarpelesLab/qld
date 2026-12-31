//! Linker scripts for PE images.
//!
//! The scripts of a link (`-T`, `--default-script`, scripts named as inputs)
//! are read by the loader the ELF backend uses
//! ([`crate::elf::script_layout::load`]), which applies the commands that
//! are options (`ENTRY`, `OUTPUT`, `SEARCH_DIR`, `INPUT`, ...) and folds the
//! rest into a [`LayoutScript`]. [`layout`] then replaces the built-in
//! recipe of [`super::layout`]:
//!
//! 1. [`place`] gives every input section to the first input section
//!    description that matches it, and places the orphans as GNU `ld`'s
//!    `place_orphan` (`pe.em`, `pep.em`) does;
//! 2. [`engine`] walks the statements, assigning addresses and symbol
//!    values, until nothing moves.
//!
//! What the linker generates (`.edata`, `.reloc`, the runtime
//! pseudo-relocation list, the SafeSEH table) takes part as input sections
//! of those names, so a script places them with `*(.edata)`, `*(.reloc)`
//! and `*(.rdata_runtime_pseudo_reloc)` as GNU `ld`'s scripts do. The
//! symbols MinGW's runtime needs come from the script; only the image base
//! and the header options (`__section_alignment__`, `__subsystem__`, ...)
//! are defined without it.
//!
//! With `INSERT`, a script named as an input, `--defsym`, or `-Ttext` and its
//! kin, the layout underneath is the built-in one, as a script
//! ([`super::layout::default_script`]).
//!
//! Commands that have no meaning in a PE image are refused by name; see
//! [`check`].

#![deny(clippy::arithmetic_side_effects)]

pub mod engine;
pub mod place;

use std::sync::Arc;

use crate::args::{InputAttrs, InputFormat, InputKind, InputSpec, LinkOptions};
use crate::elf::script_layout::load::prepare_with;
use crate::elf::script_layout::plan::{Item, LayoutScript, OutputStmt};
use crate::error::{Error, Result};
use crate::script::{OutputSectionType, SectionConstraint, Span};
use crate::symbols::{Resolution, SymbolTable, SymbolUse};

use super::machine::Machine;
use super::options::PeOptions;
use super::read::consts::IMAGE_SUBSYSTEM_WINDOWS_CUI;
use super::reloc::Value;

pub use engine::layout;

/// The link's options and layout script, after reading its scripts.
#[derive(Debug)]
pub struct Prepared {
    /// The loader's result: the options with the scripts' commands applied.
    inner: crate::elf::script_layout::load::Prepared,
}

impl Prepared {
    /// The options, with script commands applied and scripts replaced by
    /// their input lists.
    #[must_use]
    pub fn options(&self) -> &LinkOptions {
        &self.inner.options
    }

    /// Scripts and their INCLUDEs in dependency order.
    pub(crate) fn files(&self) -> &[std::path::PathBuf] {
        &self.inner.files
    }

    /// The layout script, if the link has one.
    #[must_use]
    pub fn script(&self) -> Option<&LayoutScript> {
        self.inner.script.as_ref()
    }

    /// The names scripts read (references, which extract archive members)
    /// and assign (which only need a symbol).
    #[must_use]
    pub fn internal_names(&self) -> Vec<(Vec<u8>, SymbolUse)> {
        let mut names = Vec::new();
        self.inner.add_internal_names(&mut names);
        names.retain(|(name, _)| !is_option_symbol(name));
        names
    }
}

/// Reads the scripts of the link.
///
/// # Errors
///
/// I/O and syntax errors of the scripts and of `--defsym`, and [`Error::Unimplemented`] for
/// what PE output does not support ([`check`]) and for `-b binary`.
pub fn prepare(options: &LinkOptions, machine: Machine) -> Result<Prepared> {
    if options
        .inputs
        .iter()
        .any(|input| input.attrs.format == InputFormat::Binary)
    {
        return Err(Error::Unimplemented("-b binary for PE/COFF".into()));
    }
    let default = |_: &LinkOptions| super::layout::default_script(machine);
    let mut inner = prepare_with(options, &default)?;
    if inner.script.is_none() && !options.defsym.is_empty() {
        // The engine is what evaluates `--defsym`, which the loader puts in
        // front of any script there is.
        let mut options = options.clone();
        options.inputs.push(InputSpec {
            kind: InputKind::Bytes {
                name: "--defsym".into(),
                data: Arc::from(&b"ASSERT (1, \"\")"[..]),
            },
            attrs: InputAttrs::default(),
            position: options.inputs.len(),
        });
        inner = prepare_with(&options, &default)?;
    }
    if let Some(script) = &inner.script {
        check(script)?;
    }
    Ok(Prepared { inner })
}

/// Refuses the script features PE output does not support, naming the
/// first one and where it is.
///
/// # Errors
///
/// [`Error::Unimplemented`] for `MEMORY`, `PHDRS`, `OVERLAY`, `VERSION`,
/// `NOCROSSREFS`, load addresses, `ONLY_IF_RO`/`ONLY_IF_RW`, ELF section
/// types and `INPUT_SECTION_FLAGS`.
pub fn check(script: &LayoutScript) -> Result<()> {
    let at = |span: Span, what: &str| {
        let file = script.file_of(span);
        let place = if span.line == 0 {
            file.display().to_string()
        } else {
            format!("{}:{}", file.display(), span.line)
        };
        Err(Error::Unimplemented(format!(
            "{place}: {what} in a linker script for PE/COFF"
        )))
    };
    if let Some(region) = script.regions.first() {
        return at(region.span, "MEMORY");
    }
    if let Some(phdrs) = &script.phdrs {
        return at(
            phdrs.first().map_or_else(Span::default, |phdr| phdr.span),
            "PHDRS",
        );
    }
    if let Some(node) = script.version.first() {
        return at(node.span, "VERSION");
    }
    for output in &script.outputs {
        check_output(output, &at)?;
    }
    if let Some(output) = script
        .overwrite
        .first()
        .and_then(|&index| script.output(index))
    {
        return at(
            output.span,
            "OVERWRITE_SECTIONS of a section the layout does not have",
        );
    }
    if !script.nocrossrefs.is_empty() {
        return at(Span::default(), "NOCROSSREFS");
    }
    Ok(())
}

fn check_output(output: &OutputStmt, at: &dyn Fn(Span, &str) -> Result<()>) -> Result<()> {
    use crate::elf::script_layout::plan::OverlayRole;
    if output.overlay != OverlayRole::None {
        return at(output.span, "OVERLAY");
    }
    if output.load_address.is_some() || output.load_region.is_some() {
        return at(output.span, "AT (a load address)");
    }
    if output.align_with_input {
        return at(output.span, "ALIGN_WITH_INPUT");
    }
    if output.region.is_some() {
        return at(output.span, "a memory region (>REGION)");
    }
    if !output.phdrs.is_empty() {
        return at(output.span, "a program header (:PHDR)");
    }
    match output.constraint {
        SectionConstraint::None => {}
        SectionConstraint::OnlyIfRo => return at(output.span, "ONLY_IF_RO"),
        SectionConstraint::OnlyIfRw => return at(output.span, "ONLY_IF_RW"),
        SectionConstraint::Special => return at(output.span, "SPECIAL"),
    }
    if matches!(
        output.section_type,
        OutputSectionType::Type(_) | OutputSectionType::ReadOnlyType(_)
    ) {
        return at(output.span, "TYPE = (an ELF section type)");
    }
    for item in &output.items {
        if let Item::Input { description, .. } = item
            && !description.flags.is_empty()
        {
            return at(output.span, "INPUT_SECTION_FLAGS");
        }
    }
    Ok(())
}

/// Everything the script layout needs besides
/// [`LayoutInput`](super::layout::LayoutInput).
#[derive(Clone, Copy, Debug)]
pub struct ScriptInput<'i, 'a> {
    /// The script.
    pub script: &'i LayoutScript,
    /// The link's options, for `--sort-section`, `--section-start` and
    /// `--orphan-handling`.
    pub link: &'i LinkOptions,
    /// The global symbol table.
    pub symbols: &'i SymbolTable<'a>,
    /// The resolution result.
    pub resolution: &'i Resolution<'a>,
}

/// What a script layout produces besides the sections.
#[derive(Debug, Default)]
pub struct Outcome {
    /// The symbols the script assigns, with their values. A `PROVIDE`d
    /// symbol is listed only when it applies.
    pub symbols: Vec<(Vec<u8>, Value)>,
    /// Errors: failed `ASSERT`s, undefined names, impossible addresses.
    /// Only those of the final layout count.
    pub errors: Vec<Error>,
    /// Warnings of the final layout.
    pub warnings: Vec<String>,
}

/// The names of [`option_symbol`].
const OPTION_SYMBOLS: &[&[u8]] = &[
    b"__image_base__",
    b"__ImageBase",
    b"___ImageBase",
    b"__dll__",
    b"__file_alignment__",
    b"__section_alignment__",
    b"__major_os_version__",
    b"__minor_os_version__",
    b"__major_image_version__",
    b"__minor_image_version__",
    b"__major_subsystem_version__",
    b"__minor_subsystem_version__",
    b"__subsystem__",
    b"__size_of_stack_reserve__",
    b"__size_of_stack_commit__",
    b"__size_of_heap_reserve__",
    b"__size_of_heap_commit__",
    b"__loader_flags__",
    b"__dll_characteristics__",
];

/// Whether GNU `ld`'s PE emulations define `name` themselves.
#[must_use]
pub fn is_option_symbol(name: &[u8]) -> bool {
    OPTION_SYMBOLS.contains(&name)
}

/// The names [`option_symbol`] knows.
pub fn option_symbols() -> impl Iterator<Item = &'static [u8]> {
    OPTION_SYMBOLS.iter().copied()
}

/// The value of a symbol GNU `ld`'s PE emulations define from the options,
/// before the script runs (`gld_set_symbols` in `pe.em` and `pep.em`).
#[must_use]
pub fn option_symbol(options: &PeOptions, name: &[u8]) -> Option<u64> {
    Some(match name {
        b"__image_base__" | b"__ImageBase" | b"___ImageBase" => options.effective_image_base(),
        b"__dll__" => u64::from(options.dll),
        b"__file_alignment__" => u64::from(options.file_alignment),
        b"__section_alignment__" => u64::from(options.section_alignment),
        b"__major_os_version__" => u64::from(options.os_version.major),
        b"__minor_os_version__" => u64::from(options.os_version.minor),
        b"__major_image_version__" => u64::from(options.image_version.major),
        b"__minor_image_version__" => u64::from(options.image_version.minor),
        b"__major_subsystem_version__" => u64::from(options.subsystem_version.major),
        b"__minor_subsystem_version__" => u64::from(options.subsystem_version.minor),
        b"__subsystem__" => u64::from(options.subsystem.unwrap_or(IMAGE_SUBSYSTEM_WINDOWS_CUI)),
        b"__size_of_stack_reserve__" => options.stack.0,
        b"__size_of_stack_commit__" => options.stack.1,
        b"__size_of_heap_reserve__" => options.heap.0,
        b"__size_of_heap_commit__" => options.heap.1,
        b"__loader_flags__" => 0,
        b"__dll_characteristics__" => u64::from(super::write::dll_characteristics(options)),
        _ => return None,
    })
}
