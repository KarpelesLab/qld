//! The ELF link driver's side of `--gdb-index` and `--debug-names`: which
//! inputs are read, which input sections the indexes consume, and where
//! the rendered sections go.

use crate::args::LinkOptions;
use crate::diag::{Diagnostic, DiagnosticSink};
use crate::elf::inputs::ElfInput;
use crate::elf::layout::{Trailer, is_debug_str};
use crate::elf::object::ObjectInput;
use crate::elf::refs::{Def, Refs};
use crate::elf::sections::Sections;
use crate::elf::values::Addresses;
use crate::elf::write::Prerendered;
use crate::error::Result;
use crate::ids::FileId;
use crate::symbols::Resolution;

use super::GdbIndex;
use super::input::Malformed;
use crate::debug::debug_names::DebugNames;
use crate::debug::section::{OutputCompression, compress_section};

/// The debug indexes of a link, planned before layout.
#[derive(Debug, Default)]
pub struct DebugIndexes<'a> {
    gdb_index: Option<GdbIndex<'a>>,
    debug_names: Option<DebugNames>,
    /// `.debug_names` compressed for `--compress-debug-sections`.
    compressed_names: Option<Vec<u8>>,
}

impl<'a> DebugIndexes<'a> {
    /// Reads what the indexes need from the inputs. Call it once
    /// `--gc-sections` has run (ICF may come before or after: sections it
    /// folds count as live); it only reads, so it can run alongside the
    /// relocation scan. Then call [`apply`](Self::apply).
    ///
    /// # Errors
    ///
    /// Returns errors for unreadable inputs and oversized indexes.
    pub fn build<F: crate::elf::read::ElfFormat>(
        refs: &Refs<'_, 'a, F>,
        options: &LinkOptions,
    ) -> Result<Self> {
        let mut this = Self::default();
        if !options.gdb_index && !options.debug_names {
            return Ok(this);
        }
        let objects = live_objects(refs.files, refs.resolution);
        let live = |file: usize, section: u32| refs.sections.is_present_in(file, section);
        if options.gdb_index {
            this.gdb_index = Some(GdbIndex::build(&objects, &live)?);
        }
        if options.debug_names {
            let definition = |file: usize, symbol: u32| match refs
                .target(file, usize::try_from(symbol).ok()?)?
                .def
            {
                Def::Section {
                    file,
                    section,
                    value,
                } => Some((file, section, value)),
                _ => None,
            };
            this.debug_names = Some(DebugNames::build(&objects, &live, &definition)?);
        }
        Ok(this)
    }

    /// Reports the problems found in the inputs, and drops the input
    /// sections the indexes consume from `sections`.
    pub fn apply<F: crate::elf::read::ElfFormat>(
        &mut self,
        files: &[ElfInput<'a, F>],
        resolution: &Resolution<'_>,
        sections: &mut Sections,
        diagnostics: &dyn DiagnosticSink,
    ) {
        // The merged `.debug_names` replaces the inputs'.
        if let Some(names) = &self.debug_names {
            for problem in &names.problems {
                let what = "--debug-names leaves the unit out";
                report(files, problem, what, diagnostics);
            }
            for (file, object) in live_objects(files, resolution) {
                for (index, section) in object.sections.iter().enumerate() {
                    if section.name == b".debug_names"
                        && !section.is_alloc()
                        && let Some(id) =
                            sections.id(file, u32::try_from(index).unwrap_or(u32::MAX))
                        && let Some(slot) = sections.live.get_mut(id.index())
                    {
                        *slot = false;
                    }
                }
            }
            if names.is_empty() {
                self.debug_names = None;
            }
        }
        let Some(index) = &self.gdb_index else {
            return;
        };
        for problem in &index.problems {
            report(files, problem, "--gdb-index skips the rest", diagnostics);
        }
        // `.debug_gnu_pub{names,types}` exist only to build the index.
        for (file, object) in live_objects(files, resolution) {
            for (index, section) in object.sections.iter().enumerate() {
                if super::is_consumed(section.name)
                    && let Some(id) = sections.id(file, u32::try_from(index).unwrap_or(u32::MAX))
                    && let Some(slot) = sections.live.get_mut(id.index())
                {
                    *slot = false;
                }
            }
        }
        if index.is_empty() {
            self.gdb_index = None;
        }
    }

    /// The strings to put at the end of the output's `.debug_str`.
    #[must_use]
    pub fn debug_strings(&self) -> &[u8] {
        self.debug_names
            .as_ref()
            .map_or(&[], |names| &names.strings)
    }

    /// The size of `.debug_names` (0: none).
    #[must_use]
    pub fn debug_names_size(&self) -> u64 {
        if let Some(bytes) = &self.compressed_names {
            return bytes.len() as u64;
        }
        self.debug_names.as_ref().map_or(0, DebugNames::size)
    }

    /// Renders and compresses `.debug_names` for `--compress-debug-sections`
    /// (its contents depend only on offsets within other debug sections,
    /// which compression does not change). Returns whether it is gABI
    /// compressed (`Some(true)`) or `zlib-gnu` (`Some(false)`), or `None`
    /// when there is no section or compression would not make it smaller.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Limit`] for oversized sections.
    pub fn compress<F: crate::elf::read::ElfFormat>(
        &mut self,
        addresses: &Addresses<'_, '_, F>,
        compression: OutputCompression,
    ) -> Result<Option<bool>> {
        let Some(names) = &self.debug_names else {
            return Ok(None);
        };
        let offset = |file: usize, section: u32, value: u64| {
            addresses.section_offset_address(file, section, value)
        };
        let bytes = names.render(&offset, added_strings_offset(addresses))?;
        let compressed = compress_section::<F>(&bytes, compression, 4);
        if compressed.len() >= bytes.len() {
            return Ok(None);
        }
        self.compressed_names = Some(compressed);
        Ok(Some(compression.is_gabi()))
    }

    /// The size of `.gdb_index` (0: none).
    #[must_use]
    pub fn gdb_index_size(&self) -> u64 {
        self.gdb_index.as_ref().map_or(0, GdbIndex::size)
    }

    /// Renders the indexes with the final addresses into `prerendered`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Internal`] if layout did not reserve them.
    pub fn render<F: crate::elf::read::ElfFormat>(
        &self,
        addresses: &Addresses<'_, '_, F>,
        prerendered: &mut Vec<Prerendered>,
    ) -> Result<()> {
        if let Some(names) = &self.debug_names {
            let position = generated_position(addresses, b".debug_names")?;
            let offset = |file: usize, section: u32, value: u64| {
                addresses.section_offset_address(file, section, value)
            };
            let (bytes, compressed) = match &self.compressed_names {
                Some(bytes) => (bytes.clone(), true),
                None => {
                    let strings_at = added_strings_offset(addresses);
                    (names.render(&offset, strings_at)?, false)
                }
            };
            prerendered.push(Prerendered {
                position,
                bytes,
                compressed,
                gnu: false,
            });
        }
        if !self.debug_strings().is_empty()
            && let Ok(position) = generated_position(addresses, b".debug_str")
        {
            prerendered.push(Prerendered {
                position,
                bytes: self.debug_strings().to_vec(),
                compressed: false,
                gnu: false,
            });
        }
        let Some(index) = &self.gdb_index else {
            return Ok(());
        };
        let position = generated_position(addresses, b".gdb_index")?;
        let offset = |file: usize, section: u32| addresses.section_offset_address(file, section, 0);
        let bytes = index.render(&offset, &offset)?;
        prerendered.push(Prerendered {
            position,
            bytes,
            compressed: false,
            gnu: false,
        });
        Ok(())
    }
}

/// Warns about malformed DWARF; `what` says what the index does about it.
fn report<F: crate::elf::read::ElfFormat>(
    files: &[ElfInput<'_, F>],
    (file, section, problem): &(usize, u32, Malformed),
    what: &str,
    diagnostics: &dyn DiagnosticSink,
) {
    let (name, object) = files
        .get(*file)
        .map(|f| (f.display(), f.object.as_ref()))
        .unwrap_or_default();
    let section_name = object
        .and_then(|o| o.section(*section))
        .map_or_else(String::new, |s| {
            String::from_utf8_lossy(s.name).into_owned()
        });
    diagnostics.emit(Diagnostic::warning(format!(
        "{name}:({section_name}): malformed DWARF ({} at offset {:#x}); {what}",
        problem.what, problem.offset
    )));
}

/// Where [`DebugIndexes::debug_strings`] starts in the (uncompressed)
/// output `.debug_str`: after the inputs' strings, or at 0 in a section of
/// its own when there are none.
fn added_strings_offset<F: crate::elf::read::ElfFormat>(addresses: &Addresses<'_, '_, F>) -> u64 {
    addresses
        .layout
        .sections
        .iter()
        .find(|s| s.trailer == Trailer::None && is_debug_str(s))
        .and_then(|s| s.data.last())
        .map_or(0, |&(offset, _)| offset)
}

/// The live objects of the link, as (file index, object).
fn live_objects<'x, 'a, F: crate::elf::read::ElfFormat>(
    files: &'x [ElfInput<'a, F>],
    resolution: &Resolution<'_>,
) -> Vec<(usize, &'x ObjectInput<'a, F>)> {
    files
        .iter()
        .enumerate()
        .filter(|(index, _)| resolution.is_live(FileId::new(*index)))
        .filter_map(|(index, file)| Some((index, file.object.as_ref()?)))
        .collect()
}

/// The position in the layout of the generated section `name`.
fn generated_position<F: crate::elf::read::ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    name: &[u8],
) -> Result<u32> {
    addresses
        .layout
        .sections
        .iter()
        .position(|s| {
            s.trailer == Trailer::Generated
                && (s.name == name || (s.name_prefix == b".z" && name.get(1..) == Some(s.name)))
        })
        .and_then(|p| u32::try_from(p).ok())
        .ok_or_else(|| {
            crate::Error::Internal(format!(
                "layout has no {} section",
                String::from_utf8_lossy(name)
            ))
        })
}
