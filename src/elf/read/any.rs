//! Readers whose class and byte order are known only at run time.
//!
//! The pipeline holds one object per input file and cannot be generic over
//! [`ElfFormat`] without every stage after it being generic too. The types
//! here close that gap: each is a four-way enum over the formats, and each
//! method matches once and then calls the generic reader.
//!
//! The match is per file, per section or per relocation *section*, never per
//! record: the loops that walk symbols and relocations are the generic ones,
//! reached through [`AnySymbols::for_each`] and
//! [`AnyRelocations::for_each`], so they stay monomorphized.

use super::consts::{SHT_REL, SHT_RELA};
use super::format::{Elf32Be, Elf32Le, Elf64Be, Elf64Le, ElfKind};
use super::{
    CompressionHeader, DynEntry, DynamicSymbol, EhFrameEntry, FileHeader, GnuProperties, Group,
    ObjectFile, RawSymbol, RelaSlice, Relocation, Relocations, SectionHeader, SectionIndex,
    SharedObject, Source, StringTable, Symbol, SymbolTable, SymbolVersion, VersionInfo,
};
use crate::error::Result;
use crate::target::Architecture;

/// Defines a four-way enum over [`ElfFormat`] and its `kind` accessor.
macro_rules! any_enum {
    ($(#[$doc:meta])* $name:ident, $inner:ident) => {
        $(#[$doc])*
        #[derive(Debug)]
        pub enum $name<'a> {
            /// 32-bit little-endian.
            Elf32Le($inner<'a, Elf32Le>),
            /// 32-bit big-endian.
            Elf32Be($inner<'a, Elf32Be>),
            /// 64-bit little-endian.
            Elf64Le($inner<'a, Elf64Le>),
            /// 64-bit big-endian.
            Elf64Be($inner<'a, Elf64Be>),
        }

        impl $name<'_> {
            /// The class and byte order this reader was built for.
            #[must_use]
            #[inline]
            pub fn kind(&self) -> ElfKind {
                match self {
                    Self::Elf32Le(_) => ElfKind::Elf32Le,
                    Self::Elf32Be(_) => ElfKind::Elf32Be,
                    Self::Elf64Le(_) => ElfKind::Elf64Le,
                    Self::Elf64Be(_) => ElfKind::Elf64Be,
                }
            }
        }
    };
}

/// Defines a four-way enum whose readers are `Copy`.
macro_rules! any_copy_enum {
    ($(#[$doc:meta])* $name:ident, $inner:ident) => {
        any_enum! { $(#[$doc])* $name, $inner }

        impl Clone for $name<'_> {
            fn clone(&self) -> Self {
                *self
            }
        }
        impl Copy for $name<'_> {}
    };
}

/// Matches `$v` once and evaluates `$body` with `$x` bound to the inner
/// reader; the result has the same type in every arm.
macro_rules! on {
    ($v:expr, |$x:ident| $body:expr) => {
        match $v {
            Self::Elf32Le($x) => $body,
            Self::Elf32Be($x) => $body,
            Self::Elf64Le($x) => $body,
            Self::Elf64Be($x) => $body,
        }
    };
}

/// Like [`on!`], but wraps the result in the matching variant of `$out`.
macro_rules! remap {
    ($v:expr, $out:ident, |$x:ident| $body:expr) => {
        match $v {
            Self::Elf32Le($x) => $out::Elf32Le($body),
            Self::Elf32Be($x) => $out::Elf32Be($body),
            Self::Elf64Le($x) => $out::Elf64Le($body),
            Self::Elf64Be($x) => $out::Elf64Be($body),
        }
    };
}

/// Builds `$name`'s variant for `$kind`, with `$f` bound to its format.
macro_rules! build {
    ($name:ident, $kind:expr, |$f:ident| $body:expr) => {
        match $kind {
            ElfKind::Elf32Le => {
                type $f = Elf32Le;
                $name::Elf32Le($body)
            }
            ElfKind::Elf32Be => {
                type $f = Elf32Be;
                $name::Elf32Be($body)
            }
            ElfKind::Elf64Le => {
                type $f = Elf64Le;
                $name::Elf64Le($body)
            }
            ElfKind::Elf64Be => {
                type $f = Elf64Be;
                $name::Elf64Be($body)
            }
        }
    };
}

any_copy_enum! {
    /// A symbol table of a class and byte order known at run time.
    AnySymbols, SymbolTable
}

impl<'a> AnySymbols<'a> {
    /// An empty table.
    #[must_use]
    pub fn empty(kind: ElfKind, source: Source<'a>) -> Self {
        build!(AnySymbols, kind, |F| SymbolTable::<F>::empty(source))
    }

    /// Number of symbols, the null symbol included.
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        on!(self, |t| t.len())
    }

    /// Whether the table has no entries.
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Index of the first global symbol.
    #[must_use]
    #[inline]
    pub fn first_global(&self) -> usize {
        on!(self, |t| t.first_global())
    }

    /// The section index of the table itself.
    #[must_use]
    #[inline]
    pub fn section_index(&self) -> u32 {
        on!(self, |t| t.section_index())
    }

    /// The linked string table.
    #[must_use]
    #[inline]
    pub fn strtab(&self) -> StringTable<'a> {
        on!(self, |t| t.strtab())
    }

    /// Decodes symbol `index`.
    #[must_use]
    #[inline(always)]
    pub fn get_raw(&self, index: usize) -> Option<RawSymbol> {
        on!(self, |t| t.get_raw(index))
    }

    /// Decodes symbol `index` with its name and section.
    ///
    /// # Errors
    ///
    /// Propagates the reader's errors.
    #[inline]
    pub fn get(&self, index: usize) -> Result<Symbol<'a>> {
        on!(self, |t| t.get(index))
    }

    /// The name of symbol `index`.
    ///
    /// # Errors
    ///
    /// Propagates the reader's errors.
    #[inline]
    pub fn name(&self, index: usize, raw: &RawSymbol) -> Result<&'a [u8]> {
        on!(self, |t| t.name(index, raw))
    }

    /// Where symbol `index` is defined.
    ///
    /// # Errors
    ///
    /// Propagates the reader's errors.
    #[inline]
    pub fn section(&self, index: usize, raw: &RawSymbol) -> Result<SectionIndex> {
        on!(self, |t| t.section(index, raw))
    }

    /// Where symbol `index` is defined, or `None` when it cannot be read.
    #[must_use]
    #[inline(always)]
    pub fn section_of(&self, index: usize, raw: &RawSymbol) -> Option<SectionIndex> {
        on!(self, |t| t.section_of(index, raw))
    }

    /// Decodes symbol `index` from a raw entry already read.
    ///
    /// # Errors
    ///
    /// Propagates the reader's errors.
    #[inline]
    pub fn resolve(&self, index: usize, raw: &RawSymbol) -> Result<Symbol<'a>> {
        on!(self, |t| t.resolve(index, raw))
    }

    /// Every symbol, decoded one at a time.
    ///
    /// The iterator branches on the format per entry; prefer
    /// [`for_each`](Self::for_each) in loops that matter.
    #[must_use]
    pub fn iter_raw(&self) -> AnyRawSymbolIter<'_> {
        AnyRawSymbolIter {
            table: *self,
            index: 0,
            len: self.len(),
        }
    }

    /// Symbol `index` with where it is defined, in one dispatch.
    ///
    /// The relocation loops ask for both, so reading them together halves
    /// the run-time format checks they pay.
    #[must_use]
    #[inline(always)]
    pub fn defined(&self, index: usize) -> Option<(RawSymbol, SectionIndex)> {
        on!(self, |t| {
            let raw = t.get_raw(index)?;
            let section = t.section_of(index, &raw)?;
            Some((raw, section))
        })
    }

    /// Runs `body` for every symbol from `start`, with its index.
    ///
    /// The format is chosen once, so the loop is monomorphized and decodes
    /// entries without branching on class or byte order.
    #[inline(always)]
    pub fn for_each(&self, start: usize, mut body: impl FnMut(usize, RawSymbol)) {
        on!(self, |t| {
            for (offset, raw) in t.iter_raw().skip(start).enumerate() {
                body(start.saturating_add(offset), raw);
            }
        });
    }
}

/// Decodes the symbols of an [`AnySymbols`] one at a time.
#[derive(Clone, Copy, Debug)]
pub struct AnyRawSymbolIter<'a> {
    table: AnySymbols<'a>,
    index: usize,
    len: usize,
}

impl Iterator for AnyRawSymbolIter<'_> {
    type Item = RawSymbol;

    #[inline]
    fn next(&mut self) -> Option<RawSymbol> {
        let raw = self.table.get_raw(self.index)?;
        self.index = self.index.saturating_add(1);
        Some(raw)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.len.saturating_sub(self.index);
        (left, Some(left))
    }
}

impl ExactSizeIterator for AnyRawSymbolIter<'_> {}

any_copy_enum! {
    /// The relocations of one section, of a format known at run time.
    AnyRelocations, Relocations
}

impl AnyRelocations<'_> {
    /// An empty `SHT_RELA` slice of `kind`.
    #[must_use]
    pub fn empty(kind: ElfKind) -> Self {
        build!(AnyRelocations, kind, |F| Relocations::Rela(
            RelaSlice::<F>::default()
        ))
    }

    /// Number of relocations.
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        on!(self, |r| r.len())
    }

    /// Whether there are none.
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether addends are explicit (`SHT_RELA`).
    #[must_use]
    #[inline]
    pub fn is_rela(&self) -> bool {
        on!(self, |r| r.is_rela())
    }

    /// Decodes relocation `index`.
    #[must_use]
    #[inline(always)]
    pub fn get(&self, index: usize) -> Option<Relocation> {
        on!(self, |r| r.get(index))
    }

    /// Every relocation, decoded one at a time.
    ///
    /// The iterator branches on the format per entry; prefer
    /// [`for_each`](Self::for_each) in loops that matter.
    #[must_use]
    pub fn iter(&self) -> AnyRelocIter<'_> {
        AnyRelocIter {
            relocations: *self,
            index: 0,
            len: self.len(),
        }
    }

    /// The relocations as a vector.
    #[must_use]
    pub fn to_vec(&self) -> Vec<Relocation> {
        let mut out = Vec::with_capacity(self.len());
        self.for_each(|rel| out.push(rel));
        out
    }

    /// Runs `body` for every relocation, in order.
    ///
    /// The format is chosen once, so the loop inside is monomorphized.
    #[inline(always)]
    pub fn for_each(&self, mut body: impl FnMut(Relocation)) {
        on!(self, |r| match r {
            Relocations::Rel(s) => {
                for rel in s.iter() {
                    body(rel);
                }
            }
            Relocations::Rela(s) => {
                for rel in s.iter() {
                    body(rel);
                }
            }
        });
    }

    /// Runs `body` for every relocation with the one that follows it, for
    /// the architectures whose relocations come in annotated pairs.
    #[inline(always)]
    pub fn for_each_peek(&self, mut body: impl FnMut(Relocation, Option<&Relocation>)) {
        macro_rules! walk {
            ($slice:expr) => {{
                let mut relocations = $slice.iter().peekable();
                while let Some(current) = relocations.next() {
                    body(current, relocations.peek());
                }
            }};
        }
        on!(self, |r| match r {
            Relocations::Rel(s) => walk!(s),
            Relocations::Rela(s) => walk!(s),
        });
    }
}

/// Decodes the relocations of an [`AnyRelocations`] one at a time.
#[derive(Clone, Copy, Debug)]
pub struct AnyRelocIter<'a> {
    relocations: AnyRelocations<'a>,
    index: usize,
    len: usize,
}

impl Iterator for AnyRelocIter<'_> {
    type Item = Relocation;

    #[inline]
    fn next(&mut self) -> Option<Relocation> {
        let rel = self.relocations.get(self.index)?;
        self.index = self.index.saturating_add(1);
        Some(rel)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.len.saturating_sub(self.index);
        (left, Some(left))
    }
}

impl ExactSizeIterator for AnyRelocIter<'_> {}

/// A relocation section with its header, of a format known at run time.
#[derive(Clone, Copy, Debug)]
pub struct AnyRelocationSection<'a> {
    /// Index of the relocation section itself.
    pub index: u32,
    /// Its header.
    pub header: SectionHeader,
    /// Index of the section the relocations apply to (`sh_info`).
    pub target: u32,
    /// Index of the symbol table they refer to (`sh_link`).
    pub symtab: u32,
    /// The relocations.
    pub relocations: AnyRelocations<'a>,
}

any_copy_enum! {
    /// A section group of a format known at run time.
    AnyGroup, Group
}

impl AnyGroup<'_> {
    /// Index of the `SHT_GROUP` section.
    #[must_use]
    #[inline]
    pub fn index(&self) -> u32 {
        on!(self, |g| g.index)
    }

    /// Its header.
    #[must_use]
    #[inline]
    pub fn header(&self) -> SectionHeader {
        on!(self, |g| g.header)
    }

    /// The symbol table the signature symbol lives in.
    #[must_use]
    #[inline]
    pub fn symtab(&self) -> u32 {
        on!(self, |g| g.symtab)
    }

    /// Index of the signature symbol.
    #[must_use]
    #[inline]
    pub fn signature_symbol(&self) -> u32 {
        on!(self, |g| g.signature_symbol)
    }

    /// Whether this is a COMDAT group.
    #[must_use]
    #[inline]
    pub fn is_comdat(&self) -> bool {
        on!(self, |g| g.is_comdat())
    }

    /// Number of member sections.
    #[must_use]
    #[inline]
    pub fn member_count(&self) -> usize {
        on!(self, |g| g.member_count())
    }

    /// The member section indices, as stored.
    #[must_use]
    pub fn members(&self) -> Vec<u32> {
        on!(self, |g| g.members().collect())
    }
}

any_copy_enum! {
    /// A relocatable object of a class and byte order known at run time.
    AnyObject, ObjectFile
}

impl<'a> AnyObject<'a> {
    /// Parses a relocatable object, choosing the reader from `e_ident`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`](crate::Error::Malformed) when the file is not a
    /// relocatable ELF object of a class and byte order qld reads.
    pub fn parse(data: &'a [u8], source: Source<'a>) -> Result<Self> {
        let Some(kind) = ElfKind::identify(data) else {
            return Err(source.malformed(0, "ELF magic, class or data encoding"));
        };
        let object = build!(AnyObject, kind, |F| ObjectFile::<F>::parse(data, source)?);
        Ok(object)
    }

    /// The whole file.
    #[must_use]
    #[inline]
    pub fn data(&self) -> &'a [u8] {
        on!(self, |o| o.data())
    }

    /// The file identity used in error messages.
    #[must_use]
    #[inline]
    pub fn source(&self) -> Source<'a> {
        on!(self, |o| o.source())
    }

    /// The target architecture, if qld knows `e_machine`.
    #[must_use]
    #[inline]
    pub fn architecture(&self) -> Option<Architecture> {
        on!(self, |o| o.architecture())
    }

    /// The ELF header.
    #[must_use]
    #[inline]
    pub fn header(&self) -> FileHeader {
        on!(self, |o| *o.elf().header())
    }

    /// Number of sections, section 0 included.
    #[must_use]
    #[inline]
    pub fn section_count(&self) -> usize {
        on!(self, |o| o.section_count())
    }

    /// Number of symbols.
    #[must_use]
    #[inline]
    pub fn symbol_count(&self) -> usize {
        on!(self, |o| o.symbol_count())
    }

    /// Decodes section header `index`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`](crate::Error::Malformed) when `index` is out of
    /// range.
    #[inline]
    pub fn section_header(&self, index: u32) -> Result<SectionHeader> {
        on!(self, |o| o.section_header(index))
    }

    /// File offset of section header `index`, for error messages.
    #[must_use]
    #[inline]
    pub fn section_header_offset(&self, index: u32) -> u64 {
        on!(self, |o| o.elf().section_header_offset(index))
    }

    /// The name of a section.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`](crate::Error::Malformed) when the name cannot be
    /// read.
    #[inline]
    pub fn section_name(&self, header: &SectionHeader) -> Result<&'a [u8]> {
        on!(self, |o| o.section_name(header))
    }

    /// The contents of a section.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`](crate::Error::Malformed) when they lie outside
    /// the file.
    #[inline]
    pub fn section_data(&self, header: &SectionHeader) -> Result<&'a [u8]> {
        on!(self, |o| o.section_data(header))
    }

    /// Every section header with its index.
    pub fn enumerate_sections(&self) -> impl ExactSizeIterator<Item = (u32, SectionHeader)> + '_ {
        (0..u32::try_from(self.section_count()).unwrap_or(u32::MAX))
            .map(move |index| (index, self.section_header(index).unwrap_or_default()))
    }

    /// The symbol table (empty when the object has none).
    #[must_use]
    #[inline]
    pub fn symbols(&self) -> AnySymbols<'a> {
        remap!(self, AnySymbols, |o| *o.symbols())
    }

    /// Reads a relocation section, or `Ok(None)` for other section types.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`](crate::Error::Malformed) when the contents are
    /// out of bounds or not a whole number of entries.
    pub fn relocation_section(
        &self,
        index: u32,
        header: &SectionHeader,
    ) -> Result<Option<AnyRelocationSection<'a>>> {
        if header.sh_type != SHT_REL && header.sh_type != SHT_RELA {
            return Ok(None);
        }
        macro_rules! read {
            ($o:expr, $variant:ident) => {
                $o.relocation_section(index, header)?
                    .map(|r| AnyRelocationSection {
                        index: r.index,
                        header: r.header,
                        target: r.target,
                        symtab: r.symtab,
                        relocations: AnyRelocations::$variant(r.relocations),
                    })
            };
        }
        Ok(match self {
            Self::Elf32Le(o) => read!(o, Elf32Le),
            Self::Elf32Be(o) => read!(o, Elf32Be),
            Self::Elf64Le(o) => read!(o, Elf64Le),
            Self::Elf64Be(o) => read!(o, Elf64Be),
        })
    }

    /// The index of the relocation section targeting each section, or 0.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`](crate::Error::Malformed) for malformed headers.
    #[inline]
    pub fn relocation_map(&self) -> Result<Vec<u32>> {
        on!(self, |o| o.relocation_map())
    }

    /// The section groups.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`](crate::Error::Malformed) for malformed groups.
    pub fn groups(&self) -> Result<Vec<AnyGroup<'a>>> {
        macro_rules! collect {
            ($o:expr, $variant:ident) => {{
                let mut groups = Vec::new();
                for group in $o.groups() {
                    groups.push(AnyGroup::$variant(group?));
                }
                groups
            }};
        }
        Ok(match self {
            Self::Elf32Le(o) => collect!(o, Elf32Le),
            Self::Elf32Be(o) => collect!(o, Elf32Be),
            Self::Elf64Le(o) => collect!(o, Elf64Le),
            Self::Elf64Be(o) => collect!(o, Elf64Be),
        })
    }

    /// The signature (symbol name) of a group.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`](crate::Error::Malformed) when the signature
    /// symbol or its name cannot be read.
    pub fn group_signature(&self, group: &AnyGroup<'a>) -> Result<&'a [u8]> {
        match (self, group) {
            (Self::Elf32Le(o), AnyGroup::Elf32Le(g)) => o.group_signature(g),
            (Self::Elf32Be(o), AnyGroup::Elf32Be(g)) => o.group_signature(g),
            (Self::Elf64Le(o), AnyGroup::Elf64Le(g)) => o.group_signature(g),
            (Self::Elf64Be(o), AnyGroup::Elf64Be(g)) => o.group_signature(g),
            _ => Err(self.source().malformed(0, "group from another object")),
        }
    }

    /// The compression header and compressed bytes of a `SHF_COMPRESSED`
    /// section.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`](crate::Error::Malformed) when the header is
    /// truncated.
    #[inline]
    pub fn compressed_data(
        &self,
        header: &SectionHeader,
    ) -> Result<Option<(CompressionHeader, &'a [u8])>> {
        on!(self, |o| o.compressed_data(header))
    }

    /// Size of a compression header in this class.
    #[must_use]
    #[inline]
    pub fn chdr_size(&self) -> u64 {
        if self.kind().is_32() { 12 } else { 24 }
    }

    /// The GNU properties of `.note.gnu.property`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`](crate::Error::Malformed) for malformed notes.
    #[inline]
    pub fn gnu_properties(&self) -> Result<GnuProperties> {
        on!(self, |o| o.gnu_properties())
    }

    /// Whether a section is `.eh_frame`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`](crate::Error::Malformed) when the name cannot be
    /// read.
    #[inline]
    pub fn is_eh_frame(&self, header: &SectionHeader) -> Result<bool> {
        on!(self, |o| o.is_eh_frame(header))
    }

    /// Splits an `.eh_frame` section into records, with `relocations` (the
    /// relocation section targeting it, if any).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`](crate::Error::Malformed) for malformed records.
    pub fn eh_frame(
        &self,
        header: &SectionHeader,
        relocations: Option<AnyRelocations<'a>>,
    ) -> Result<Vec<EhFrameEntry<'a>>> {
        macro_rules! split {
            ($o:expr, $variant:ident) => {{
                let relocs = match relocations {
                    Some(AnyRelocations::$variant(r)) => r,
                    _ => Relocations::Rela(RelaSlice::default()),
                };
                $o.eh_frame_records(header, relocs)
            }};
        }
        match self {
            Self::Elf32Le(o) => split!(o, Elf32Le),
            Self::Elf32Be(o) => split!(o, Elf32Be),
            Self::Elf64Le(o) => split!(o, Elf64Le),
            Self::Elf64Be(o) => split!(o, Elf64Be),
        }
    }

    /// Whether the object carries GCC LTO IR.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`](crate::Error::Malformed) when a section name
    /// cannot be read.
    #[inline]
    pub fn has_gcc_lto_ir(&self) -> Result<bool> {
        on!(self, |o| o.has_gcc_lto_ir())
    }
}

any_enum! {
    /// A shared object of a class and byte order known at run time.
    AnyShared, SharedObject
}

impl<'a> AnyShared<'a> {
    /// Parses a shared object, choosing the reader from `e_ident`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`](crate::Error::Malformed) when the file is not a
    /// shared object of a class and byte order qld reads.
    pub fn parse(data: &'a [u8], source: Source<'a>) -> Result<Self> {
        let Some(kind) = ElfKind::identify(data) else {
            return Err(source.malformed(0, "ELF magic, class or data encoding"));
        };
        let shared = build!(AnyShared, kind, |F| SharedObject::<F>::parse(data, source)?);
        Ok(shared)
    }

    /// The file identity used in error messages.
    #[must_use]
    #[inline]
    pub fn source(&self) -> Source<'a> {
        on!(self, |s| s.source())
    }

    /// The ELF header.
    #[must_use]
    #[inline]
    pub fn header(&self) -> FileHeader {
        on!(self, |s| *s.elf().header())
    }

    /// The target architecture, if qld knows `e_machine`.
    #[must_use]
    #[inline]
    pub fn architecture(&self) -> Option<Architecture> {
        on!(self, |s| s.architecture())
    }

    /// `DT_SONAME`, if any.
    #[must_use]
    #[inline]
    pub fn soname(&self) -> Option<&'a [u8]> {
        on!(self, |s| s.soname())
    }

    /// Whether the object has a `.gnu.hash` table.
    #[must_use]
    #[inline]
    pub fn has_gnu_hash(&self) -> bool {
        on!(self, |s| s.has_gnu_hash())
    }

    /// Whether the object has a `.hash` table.
    #[must_use]
    #[inline]
    pub fn has_sysv_hash(&self) -> bool {
        on!(self, |s| s.has_sysv_hash())
    }

    /// The dynamic array.
    #[must_use]
    pub fn dynamic_entries(&self) -> Vec<DynEntry> {
        on!(self, |s| s.dynamic_entries().collect())
    }

    /// A string of `.dynstr`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`](crate::Error::Malformed) when the offset is out
    /// of range.
    #[inline]
    pub fn dynamic_string(&self, offset: u64) -> Result<&'a [u8]> {
        on!(self, |s| s.dynamic_string(offset))
    }

    /// The `DT_NEEDED` names.
    #[must_use]
    pub fn needed(&self) -> Vec<Result<&'a [u8]>> {
        on!(self, |s| s.needed().collect())
    }

    /// The dynamic symbol table.
    #[must_use]
    #[inline]
    pub fn symbols(&self) -> AnySymbols<'a> {
        remap!(self, AnySymbols, |s| *s.symbols())
    }

    /// Number of dynamic symbols.
    #[must_use]
    #[inline]
    pub fn symbol_count(&self) -> usize {
        on!(self, |s| s.symbol_count())
    }

    /// The version definitions and needs, by version index.
    #[must_use]
    #[inline]
    pub fn versions(&self) -> &[Option<VersionInfo<'a>>] {
        on!(self, |s| s.versions())
    }

    /// The version of dynamic symbol `index`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`](crate::Error::Malformed) for malformed version
    /// sections.
    #[inline]
    pub fn symbol_version(&self, index: usize) -> Result<SymbolVersion<'a>> {
        on!(self, |s| s.symbol_version(index))
    }

    /// The dynamic symbols with their names and versions.
    #[must_use]
    pub fn dynamic_symbols(&self) -> Vec<Result<DynamicSymbol<'a>>> {
        on!(self, |s| s.dynamic_symbols().collect())
    }
}
