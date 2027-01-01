//! GNU `-z unique-symbol` numbers each spelling of a kept input local
//! independently, in symbol table order. Only the numbers have to survive
//! until the parallel writers fill the two tables.

#![deny(clippy::arithmetic_side_effects)]

use std::io::Write;

use super::inputs::ElfInput;
use super::read::{ElfFormat, consts::STT_FILE};

#[derive(Debug, Default)]
pub(super) struct Suffixes(Vec<Box<[Suffix]>>);

/// One-based occurrence count, with zero reserved for an unchanged name.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Suffix(u32);

impl Suffix {
    pub(super) fn len(self) -> usize {
        self.0.checked_sub(1).map_or(0, |n| {
            (n.checked_ilog2().unwrap_or(0) as usize >> 2).saturating_add(2)
        })
    }

    /// Write a local name and its suffix into the zero-filled string table.
    pub(super) fn write(self, out: &mut [u8], start: usize, name: &[u8]) -> usize {
        let end = start.saturating_add(name.len());
        if let Some(dest) = out.get_mut(start..end) {
            dest.copy_from_slice(name);
        }
        let next = end.saturating_add(self.len());
        if let Some(n) = self.0.checked_sub(1)
            && let Some(mut dest) = out.get_mut(end..next)
        {
            let _ = write!(dest, ".{n:x}");
        }
        next.saturating_add(1)
    }
}

impl Suffixes {
    pub(super) fn plan<'a, 'b, F: ElfFormat>(
        enabled: bool,
        files: &[ElfInput<'a, F>],
        locals: impl Iterator<Item = &'b [u32]>,
    ) -> Self {
        if !enabled {
            return Self::default();
        }
        let mut counts = hashbrown::HashMap::<&[u8], u32>::new();
        let mut tables = Vec::with_capacity(files.len());
        for (file, kept) in files.iter().zip(locals) {
            let mut suffixes = Vec::with_capacity(kept.len());
            if let Some(object) = &file.object {
                let symbols = object.elf.symbols();
                for &index in kept {
                    let index = index as usize;
                    let name = symbols
                        .get_raw(index)
                        .filter(|raw| raw.kind() != STT_FILE)
                        .and_then(|raw| symbols.name(index, &raw).ok())
                        .filter(|name| !name.is_empty());
                    suffixes.push(name.map_or_else(Suffix::default, |name| {
                        let count = counts.entry(name).or_default();
                        *count = count.saturating_add(1);
                        Suffix(*count)
                    }));
                }
            }
            tables.push(suffixes.into_boxed_slice());
        }
        Self(tables)
    }

    pub(super) fn size(&self, file: usize) -> usize {
        self.0.get(file).map_or(0, |suffixes| {
            suffixes
                .iter()
                .fold(0usize, |n, s| n.saturating_add(s.len()))
        })
    }

    pub(super) fn file(&self, file: usize) -> impl Iterator<Item = Suffix> + '_ {
        self.0
            .get(file)
            .map_or(&[][..], AsRef::as_ref)
            .iter()
            .copied()
            .chain(std::iter::repeat(Suffix::default()))
    }
}
