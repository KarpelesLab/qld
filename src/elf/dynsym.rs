//! The dynamic symbol table and everything built from it: `.dynsym`,
//! `.dynstr`, `.gnu.hash`/`.hash`, `.gnu.version`, `.gnu.version_r`,
//! `.gnu.version_d`, and the `.dynamic` entries.
//!
//! [`plan`] runs after the relocation scan and synthetic section planning,
//! so it knows which symbols dynamic relocations need, and fixes every size:
//! the symbol order, the string table, the version tables and the hash
//! tables are built here, since none of them depends on an address. Symbol
//! values and `.dynamic` values are written after layout ([`write_dynsym`],
//! [`write_dynamic`]).
//!
//! **Which symbols.** Imports: symbols defined by a needed shared library
//! that a regular object refers to, and undefined preemptible symbols that a
//! dynamic relocation needs (or, in a shared object, that a regular object
//! refers to). Exports: symbols [`export`](super::export) marked, copy
//! relocations, and the version definitions of a shared object.
//!
//! **Order.** Imports first, in symbol ID order, then the defined symbols.
//! With `.gnu.hash`, the defined symbols are sorted by hash bucket, as the
//! format requires; imports are not hashed.

#![deny(clippy::arithmetic_side_effects)]

use std::hash::BuildHasher;

use hashbrown::HashTable;
use rayon::prelude::*;

use crate::args::{HashStyle, LinkOptions};
use crate::elf::read::VersionKind;
use crate::elf::read::consts::{
    DF_1_GLOBAL, DF_1_GLOBAUDIT, DF_1_GROUP, DF_1_INITFIRST, DF_1_INTERPOSE, DF_1_LOADFLTR,
    DF_1_NODEFLIB, DF_1_NODELETE, DF_1_NODUMP, DF_1_NOOPEN, DF_1_NOW, DF_1_ORIGIN, DF_1_PIE,
    DF_1_SINGLETON, DF_BIND_NOW, DF_ORIGIN, DF_STATIC_TLS, DF_SYMBOLIC, DF_TEXTREL, DT_AUDIT,
    DT_AUXILIARY, DT_DEBUG, DT_DEPAUDIT, DT_FILTER, DT_FINI, DT_FINI_ARRAY, DT_FINI_ARRAYSZ,
    DT_FLAGS, DT_FLAGS_1, DT_GNU_HASH, DT_HASH, DT_INIT, DT_INIT_ARRAY, DT_INIT_ARRAYSZ, DT_JMPREL,
    DT_NEEDED, DT_NULL, DT_PLTGOT, DT_PLTREL, DT_PLTRELSZ, DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ,
    DT_RELA, DT_RELACOUNT, DT_RELAENT, DT_RELASZ, DT_RELR, DT_RELRENT, DT_RELRSZ, DT_RPATH,
    DT_RUNPATH, DT_SONAME, DT_STRSZ, DT_STRTAB, DT_SYMBOLIC, DT_SYMENT, DT_SYMTAB, DT_TEXTREL,
    DT_VERDEF, DT_VERDEFNUM, DT_VERNEED, DT_VERNEEDNUM, DT_VERSYM, SHN_ABS, SHN_UNDEF, STB_GLOBAL,
    STB_WEAK, STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE, STT_OBJECT, STT_TLS, STV_DEFAULT, STV_PROTECTED,
    VER_FLG_BASE, VER_NDX_GLOBAL, VERSYM_HIDDEN,
};
use crate::elf::read::format::with_format;
use crate::elf::read::{DynEntry, ElfFormat, ElfKind, RawRecord, RawSymbol};
use crate::error::{Error, Result};
use crate::ids::SymbolId;
use crate::symbols::{DefinitionKind, SymbolFlags, SymbolTable};

use super::arch::Arch;
use super::dso::{Needed, REF_REGULAR, REF_REGULAR_STRONG};
use super::export::{Exports, Mode, PREEMPTIBLE, merged_visibility};
use super::refs::{Def, LINKER_FILE, Refs};
use super::rules::Synthetic;
use super::scan::REF_LIVE;
use super::scan::ScanResult;
use super::synth::Synth;
use super::values::Addresses;

/// Encodes a `u16` in the byte order of `kind`.
#[inline]
fn e16(kind: ElfKind, value: u16) -> [u8; 2] {
    match kind.endianness() {
        crate::target::Endianness::Little => value.to_le_bytes(),
        crate::target::Endianness::Big => value.to_be_bytes(),
    }
}

/// Encodes a `u32` in the byte order of `kind`.
#[inline]
fn e32(kind: ElfKind, value: u32) -> [u8; 4] {
    match kind.endianness() {
        crate::target::Endianness::Little => value.to_le_bytes(),
        crate::target::Endianness::Big => value.to_be_bytes(),
    }
}

/// Encodes a `u64` in the byte order of `kind`.
#[inline]
fn e64(kind: ElfKind, value: u64) -> [u8; 8] {
    match kind.endianness() {
        crate::target::Endianness::Little => value.to_le_bytes(),
        crate::target::Endianness::Big => value.to_be_bytes(),
    }
}

/// One `.dynsym` entry after the null symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// A global symbol.
    Symbol(SymbolId),
    /// The symbol a version definition (by index) gets in a shared object.
    Version(u16),
}

/// The value of a `.dynamic` entry, resolved after layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DynValue {
    /// A constant.
    Value(u64),
    /// The address of a synthetic part.
    Address(Synthetic),
    /// The size of a synthetic part.
    Size(Synthetic),
    /// The address of an output section, by name.
    OutputAddress(&'static [u8]),
    /// The size of an output section, by name.
    OutputSize(&'static [u8]),
    /// The address of a symbol.
    Symbol(SymbolId),
    /// An address inside a synthetic part: its start plus an offset.
    AddressPlus(Synthetic, u64),
}

/// The planned dynamic symbol table and `.dynamic` section.
#[derive(Debug, Default)]
pub struct DynamicPlan {
    /// The ELF class and byte order the tables are written in.
    pub kind: ElfKind,
    /// Whether the output has dynamic sections at all.
    pub enabled: bool,
    /// The entries after the null symbol; entry `i` has index `i + 1`.
    pub entries: Vec<Entry>,
    /// Index in `entries` of the first hashed (defined) symbol.
    pub first_hashed: usize,
    /// `.dynsym` index of each symbol (0 when not in the table), by ID.
    index: Vec<u32>,
    /// `.dynstr` offset of each entry's name.
    pub names: Vec<u32>,
    /// The architecture's `st_other` bits of each entry (AArch64's
    /// `STO_AARCH64_VARIANT_PCS`); empty when no entry has any.
    pub other: Vec<u8>,
    /// `.gnu.version` of each entry, including the null entry; empty when
    /// the output has no versions.
    pub versym: Vec<u16>,
    /// `.dynstr` contents.
    pub dynstr: Vec<u8>,
    /// `.gnu.hash` contents (empty if not written).
    pub gnu_hash: Vec<u8>,
    /// `.hash` contents (empty if not written).
    pub sysv_hash: Vec<u8>,
    /// `.gnu.version_r` contents.
    pub verneed: Vec<u8>,
    /// Number of `.gnu.version_r` file entries.
    pub verneed_count: u64,
    /// `.gnu.version_d` contents.
    pub verdef: Vec<u8>,
    /// Number of `.gnu.version_d` entries.
    pub verdef_count: u64,
    /// `.dynamic` entries, `DT_NULL` included.
    pub dynamic: Vec<(i64, DynValue)>,
}

impl DynamicPlan {
    /// The `.dynsym` index of `id`, or 0.
    #[must_use]
    pub fn index_of(&self, id: SymbolId) -> u32 {
        self.index.get(id.index()).copied().unwrap_or(0)
    }

    /// The architecture's `st_other` bits of `id`'s entry, or 0.
    #[must_use]
    pub fn other_of(&self, id: SymbolId) -> u8 {
        (self.index_of(id) as usize)
            .checked_sub(1)
            .and_then(|position| self.other.get(position))
            .copied()
            .unwrap_or(0)
    }

    /// The number of `.dynsym` entries, the null entry included.
    #[must_use]
    pub fn count(&self) -> u64 {
        u64::try_from(self.entries.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1)
    }

    /// Sizes and alignments of the planned sections, for [`Synth`].
    #[must_use]
    pub fn sizes(&self) -> Vec<(Synthetic, u64, u64)> {
        if !self.enabled {
            return Vec::new();
        }
        let len = |v: &[u8]| u64::try_from(v.len()).unwrap_or(u64::MAX);
        vec![
            (
                Synthetic::DynSym,
                self.count().saturating_mul(self.kind.sym_size()),
                self.kind.word_size(),
            ),
            (Synthetic::DynStr, len(&self.dynstr), 1),
            (
                Synthetic::GnuHash,
                len(&self.gnu_hash),
                self.kind.word_size(),
            ),
            // GNU ld aligns the ELF64 `.hash` to 8 (the ELF32 one to 4).
            (Synthetic::Hash, len(&self.sysv_hash), self.kind.word_size()),
            (
                Synthetic::VerSym,
                u64::try_from(self.versym.len())
                    .unwrap_or(u64::MAX)
                    .saturating_mul(2),
                2,
            ),
            (
                Synthetic::VerNeed,
                len(&self.verneed),
                self.kind.word_size(),
            ),
            (Synthetic::VerDef, len(&self.verdef), self.kind.word_size()),
            (
                Synthetic::Dynamic,
                u64::try_from(self.dynamic.len())
                    .unwrap_or(u64::MAX)
                    .saturating_mul(self.kind.dyn_size()),
                self.kind.word_size(),
            ),
        ]
    }
}

/// A string table under construction, deduplicating whole strings.
struct StrTab {
    data: Vec<u8>,
    /// Offsets of the strings added one by one, keyed by their hash.
    seen: HashTable<(u64, u32)>,
    /// (hash, offset) of the strings added by [`StrTab::add_all`], sorted.
    bulk: Vec<(u64, u32)>,
    hasher: foldhash::fast::FixedState,
}

/// Strings that one parallel task of [`StrTab::add_all`] copies.
const STRINGS_PER_TASK: usize = 4096;

impl StrTab {
    fn new() -> Self {
        Self {
            data: vec![0],
            seen: HashTable::new(),
            bulk: Vec::new(),
            hasher: foldhash::fast::FixedState::with_seed(0x6479_6e73),
        }
    }

    /// The string at `offset`, without its terminator.
    fn string_at(data: &[u8], offset: u32) -> &[u8] {
        let rest = data.get(offset as usize..).unwrap_or_default();
        let end = crate::elf::read::strtab::find_nul(rest).unwrap_or(rest.len());
        rest.get(..end).unwrap_or_default()
    }

    /// The offset of `text` if it was added already.
    fn find(&self, hash: u64, text: &[u8]) -> Option<u32> {
        let data = &self.data;
        if let Some(&(_, offset)) = self.seen.find(hash, |&(h, offset)| {
            h == hash && Self::string_at(data, offset) == text
        }) {
            return Some(offset);
        }
        let start = self.bulk.partition_point(|&(h, _)| h < hash);
        self.bulk
            .get(start..)?
            .iter()
            .take_while(|&&(h, _)| h == hash)
            .find(|&&(_, offset)| Self::string_at(data, offset) == text)
            .map(|&(_, offset)| offset)
    }

    fn add(&mut self, text: &[u8]) -> Result<u32> {
        if text.is_empty() {
            return Ok(0);
        }
        let hash = self.hasher.hash_one(text);
        if let Some(offset) = self.find(hash, text) {
            return Ok(offset);
        }
        let offset = u32::try_from(self.data.len())
            .map_err(|_| Error::Limit("dynamic string table larger than 4 GiB".into()))?;
        self.data.extend_from_slice(text);
        self.data.push(0);
        self.seen.insert_unique(hash, (hash, offset), |&(h, _)| h);
        Ok(offset)
    }

    /// Adds `texts` in order and returns their offsets: the same offsets
    /// and contents as calling [`add`](Self::add) on each, in parallel.
    ///
    /// Large batches hash, find strings already present, and copy in
    /// parallel. Duplicates within `texts` are found by sorting the new
    /// strings by hash; the offsets are then assigned in order, where each
    /// string's first occurrence takes the next free offset.
    fn add_all(&mut self, texts: &[&[u8]]) -> Result<Vec<u32>> {
        let too_large = || Error::Limit("dynamic string table larger than 4 GiB".into());
        // With no parallel copies to overlap, append directly and use
        // the same hash table as later additions. Avoid the sort and the
        // temporary leader, hash and copy lists for small or serial links.
        if texts.len() <= STRINGS_PER_TASK || rayon::current_num_threads() == 1 {
            self.seen.reserve(texts.len(), |&(hash, _)| hash);
            let offsets = texts
                .iter()
                .map(|text| self.add(text))
                .collect::<Result<_>>()?;
            u32::try_from(self.data.len()).map_err(|_| too_large())?;
            return Ok(offsets);
        }
        let this = &*self;
        let found: Vec<(u64, Option<u32>)> = texts
            .par_iter()
            .with_min_len(STRINGS_PER_TASK)
            .map(|&text| {
                if text.is_empty() {
                    return (0, Some(0));
                }
                let hash = this.hasher.hash_one(text);
                (hash, this.find(hash, text))
            })
            .collect();
        // New strings by (hash, position); the first of equal contents
        // leads the others.
        let mut order: Vec<u32> = (0..texts.len())
            .filter(|&i| found[i].1.is_none())
            .map(|i| u32::try_from(i).unwrap_or(u32::MAX))
            .collect();
        order.par_sort_unstable_by_key(|&i| (found[i as usize].0, i));
        let mut leader: Vec<u32> = (0..texts.len())
            .map(|i| u32::try_from(i).unwrap_or(u32::MAX))
            .collect();
        for run in order.chunk_by(|&a, &b| found[a as usize].0 == found[b as usize].0) {
            for (at, &i) in run.iter().enumerate() {
                let text = texts[i as usize];
                if let Some(&first) = run[..at]
                    .iter()
                    .find(|&&j| leader[j as usize] == j && texts[j as usize] == text)
                {
                    leader[i as usize] = first;
                }
            }
        }
        let mut offsets = vec![0u32; texts.len()];
        let mut cursor = self.data.len();
        // Leaders, in order, with their offsets: what to copy.
        let mut copies: Vec<(usize, u32)> = Vec::new();
        for (i, &(_, existing)) in found.iter().enumerate() {
            offsets[i] = match existing {
                Some(offset) => offset,
                None if leader[i] as usize == i => {
                    let offset = u32::try_from(cursor).map_err(|_| too_large())?;
                    cursor = cursor
                        .checked_add(texts[i].len())
                        .and_then(|c| c.checked_add(1))
                        .ok_or_else(too_large)?;
                    copies.push((i, offset));
                    offset
                }
                None => offsets[leader[i] as usize],
            };
        }
        u32::try_from(cursor).map_err(|_| too_large())?;
        let start = self.data.len();
        self.data.resize(cursor, 0);
        {
            // Each task copies a run of consecutive strings into its own
            // slice of the new data.
            // Offsets and lengths are below `cursor`, which fits in u32,
            // so these sums cannot overflow.
            type Task<'t, 'd> = (&'t [(usize, u32)], &'d mut [u8]);
            let mut tasks: Vec<Task<'_, '_>> = Vec::new();
            let mut rest = &mut self.data[start..];
            let mut base = start;
            for chunk in copies.chunks(STRINGS_PER_TASK) {
                let end = chunk.last().map_or(base, |&(i, offset)| {
                    (offset as usize)
                        .saturating_add(texts[i].len())
                        .saturating_add(1)
                });
                let (head, tail) = std::mem::take(&mut rest).split_at_mut(end.saturating_sub(base));
                tasks.push((chunk, head));
                rest = tail;
                base = end;
            }
            tasks.into_par_iter().for_each(|(chunk, out)| {
                let base = chunk.first().map_or(0, |&(_, offset)| offset as usize);
                for &(i, offset) in chunk {
                    let at = (offset as usize).saturating_sub(base);
                    let text = texts[i];
                    if let Some(dest) = out.get_mut(at..at.saturating_add(text.len())) {
                        dest.copy_from_slice(text);
                    }
                }
            });
        }
        // The new strings are already ordered by (hash, position).
        // Their first occurrences were copied in increasing offset order.
        // A single batch (the normal case) needs no second sort.
        let first_batch = self.bulk.is_empty();
        self.bulk.reserve(copies.len());
        self.bulk.extend(
            order
                .into_iter()
                .filter(|&i| leader[i as usize] == i)
                .map(|i| (found[i as usize].0, offsets[i as usize])),
        );
        if !first_batch {
            self.bulk.par_sort_unstable();
        }
        Ok(offsets)
    }
}

/// The first eight bytes of the reversed name, most significant first.
/// NUL never occurs inside a name, so zero padding sorts a short suffix
/// before any longer string ending in it.
fn suffix_key(name: &[u8]) -> u64 {
    if let Some(bytes) = name.last_chunk::<8>() {
        return u64::from_le_bytes(*bytes);
    }
    let mut bytes = [0; 8];
    for (dest, &byte) in bytes.iter_mut().rev().zip(name.iter().rev()) {
        *dest = byte;
    }
    u64::from_le_bytes(bytes)
}

impl StrTab {
    /// The offset of `text` if it is in the table.
    fn lookup(&self, text: &[u8]) -> Option<u32> {
        if text.is_empty() {
            return Some(0);
        }
        self.find(self.hasher.hash_one(text), text)
    }

    /// The table with every string that is the tail of another one sharing
    /// that one's bytes, as GNU ld (and lld at `-O2`) write `.dynstr`.
    ///
    /// The strings that stay keep their order; [`TailMerged::offset`] maps
    /// an offset of this table to the merged one.
    fn tail_merge(&self) -> Result<TailMerged> {
        let too_large = || Error::Limit("dynamic string table larger than 4 GiB".into());
        // (offset, length) of each string, in table order. The strings are
        // distinct: the table deduplicates whole strings.
        let mut strings: Vec<(u32, u32)> = Vec::new();
        let mut at = 1usize;
        while let Some(rest) = self.data.get(at..)
            && !rest.is_empty()
        {
            let len = crate::elf::read::strtab::find_nul(rest).unwrap_or(rest.len());
            strings.push((
                u32::try_from(at).map_err(|_| too_large())?,
                u32::try_from(len).map_err(|_| too_large())?,
            ));
            at = at.saturating_add(len).saturating_add(1);
        }
        let data = &self.data;
        let text = |&(offset, len): &(u32, u32)| -> &[u8] {
            data.get(offset as usize..(offset as usize).saturating_add(len as usize))
                .unwrap_or_default()
        };
        // By reversed contents, a string sorts just before the strings it
        // is a tail of. Most comparisons need only the cached suffix and
        // avoid following two offsets back into the string table.
        let count = u32::try_from(strings.len()).map_err(|_| too_large())?;
        let mut order: Vec<_> = (0..count)
            .into_par_iter()
            .with_min_len(STRINGS_PER_TASK)
            .map(|i| (suffix_key(text(&strings[i as usize])), i))
            .collect();
        let rest = |i: u32| {
            let name = text(&strings[i as usize]);
            &name[..name.len().saturating_sub(8)]
        };
        order.par_sort_unstable_by(|&(a, i), &(b, j)| {
            a.cmp(&b)
                .then_with(|| rest(i).iter().rev().cmp(rest(j).iter().rev()))
        });
        // Walking back, each string is either a tail of the last one kept
        // (which every string between them is a tail of, too) or kept.
        const KEPT: u32 = u32::MAX;
        let mut holder = vec![KEPT; strings.len()];
        let mut last: Option<u32> = None;
        for &(_, index) in order.iter().rev() {
            match last {
                Some(kept)
                    if text(&strings[kept as usize]).ends_with(text(&strings[index as usize])) =>
                {
                    holder[index as usize] = kept;
                }
                _ => last = Some(index),
            }
        }
        drop(order);
        let mut merged = Vec::with_capacity(self.data.len());
        merged.push(0u8);
        let mut new = vec![0u32; strings.len()];
        for (index, string) in strings.iter().enumerate() {
            if holder[index] == KEPT {
                new[index] = u32::try_from(merged.len()).map_err(|_| too_large())?;
                merged.extend_from_slice(text(string));
                merged.push(0);
            }
        }
        for (index, &(_, len)) in strings.iter().enumerate() {
            let kept = holder[index];
            if kept != KEPT {
                // The holder is at least as long as its tail.
                new[index] = new[kept as usize]
                    .saturating_add(strings[kept as usize].1)
                    .saturating_sub(len);
            }
        }
        Ok(TailMerged {
            data: merged,
            old: strings.iter().map(|&(offset, _)| offset).collect(),
            new,
        })
    }
}

/// A [`StrTab`] after tail merging.
struct TailMerged {
    /// The merged table.
    data: Vec<u8>,
    /// Offsets of the strings in the table it was made from, ascending.
    old: Vec<u32>,
    /// Offset of each of those strings in `data`.
    new: Vec<u32>,
}

impl TailMerged {
    /// Bulk names were appended consecutively in first-occurrence order.
    /// Only pre-existing names and repeated names need a binary search.
    fn remap_names(&self, names: &mut [u32], start: usize) {
        let mut next = self.old.partition_point(|&o| (o as usize) < start);
        for offset in names {
            if self.old.get(next) == Some(offset) {
                *offset = self.new[next];
                next = next.saturating_add(1);
            } else {
                *offset = self.offset(*offset);
            }
        }
    }

    /// The offset in the merged table of the string at `offset` of the
    /// table it was made from; 0 (the empty string) for any other offset.
    fn offset(&self, offset: u32) -> u32 {
        self.old
            .binary_search(&offset)
            .ok()
            .and_then(|index| self.new.get(index))
            .copied()
            .unwrap_or(0)
    }
}

/// The GNU hash of a symbol name.
#[must_use]
pub fn gnu_hash(name: &[u8]) -> u32 {
    name.iter().fold(5381u32, |h, &b| {
        h.wrapping_mul(33).wrapping_add(u32::from(b))
    })
}

/// The System V ELF hash of a name.
#[must_use]
pub fn sysv_hash(name: &[u8]) -> u32 {
    let mut h = 0u32;
    for &b in name {
        h = (h << 4).wrapping_add(u32::from(b));
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

/// What the planner needs from the rest of the link.
pub struct PlanInput<'p, 'r, 'a, F: crate::elf::read::ElfFormat = crate::elf::read::Elf64Le> {
    /// Relocation targets and the symbol table.
    pub refs: &'p Refs<'r, 'a, F>,
    /// Needed shared objects.
    pub needed: &'p Needed,
    /// The output mode.
    pub mode: Mode,
    /// Options.
    pub options: &'p LinkOptions,
    /// Synthetic sections (GOT, PLT, copies, relocation counts).
    pub synth: &'p Synth,
    /// Exports and versions.
    pub exports: &'p Exports,
    /// The relocation scan.
    pub scan: &'p ScanResult,
    /// Whether each named output section has contents.
    pub has_output: &'p (dyn Fn(&[u8]) -> bool + Sync),
    /// The `DT_SONAME` of a shared object output, or its file name.
    pub soname: Option<Vec<u8>>,
}

/// Whether import `id` is a `__tls_get_addr` that nothing calls any more:
/// relaxed thread-local accesses leave only their relocations for it
/// behind. On PowerPC64 GNU ld then drops it from both symbol tables.
#[must_use]
pub fn relaxed_tls_call(arch: Arch, symbols: &SymbolTable<'_>, id: SymbolId) -> bool {
    matches!(arch, Arch::Ppc64 | Arch::Ppc64Be)
        && !symbols.flags(id).intersects(
            SymbolFlags::NEEDS_GOT
                | SymbolFlags::NEEDS_PLT
                | SymbolFlags::NEEDS_DYNSYM
                | SymbolFlags::NEEDS_COPY_RELOC,
        )
        && symbols.name(id).bytes() == b"__tls_get_addr"
}

/// The type of a symbol nothing defines: `STT_TLS` when the code accesses
/// it as thread-local, as the objects' own symbols have it.
#[must_use]
pub fn undefined_type(flags: SymbolFlags) -> u8 {
    let tls = SymbolFlags::NEEDS_TLSGD
        | SymbolFlags::NEEDS_GOTTPOFF
        | SymbolFlags::NEEDS_TLSDESC
        | super::scan::NEEDS_GOTDTPOFF;
    if flags.intersects(tls) {
        STT_TLS
    } else {
        STT_NOTYPE
    }
}

/// Whether a symbol nothing defines gets a `.dynsym` entry, for the dynamic
/// linker to look up.
#[must_use]
pub fn imports_undefined(flags: SymbolFlags, mode: Mode, options: &LinkOptions) -> bool {
    // As for imports, a reference from code --gc-sections removed does not
    // count (GNU ld leaves it out).
    let referenced =
        flags.contains(REF_REGULAR) && (!options.gc_sections || flags.contains(REF_LIVE));
    // `-z dynamic-undefined-weak`: in an executable too, though every
    // reference in it is already bound to zero.
    let all = mode.shared
        || mode.weak_undefined == Some(true) && !flags.contains(SymbolFlags::REFERENCED);
    mode.dynamic
        && flags.contains(PREEMPTIBLE)
        && (flags.intersects(dynamic_needs()) || (all && referenced))
}

/// The version of a symbol defined by a shared object: `(file, name)`.
/// For a symbol a shared library defines under a non-base version, the
/// library's file index and the version name.
#[must_use]
pub fn import_version<'a, F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, 'a, F>,
    id: SymbolId,
) -> Option<(usize, &'a [u8])> {
    let def = refs.symbols.definition(id);
    if def.kind != DefinitionKind::Shared {
        return None;
    }
    let file = def.file.index();
    let input = refs.files.get(file)?;
    if let Some(name) = input.import_version {
        return Some((file, name));
    }
    let shared = input.shared.as_ref()?;
    let index = *shared.symbols.get(def.index as usize)?;
    let version = shared.elf.symbol_version(index as usize).ok()?;
    let info = version.info?;
    (version.index > VER_NDX_GLOBAL && !info.is_base() && info.kind == VersionKind::Defined)
        .then_some((file, info.name))
}

/// The version glibc requires of objects that use `DT_RELR`.
pub const GLIBC_ABI_DT_RELR: &[u8] = b"GLIBC_ABI_DT_RELR";

/// The version glibc requires of objects that keep GNU general-dynamic or
/// local-dynamic TLS (`--gnu-tls-tag`).
pub const GLIBC_ABI_GNU_TLS: &[u8] = b"GLIBC_ABI_GNU_TLS";

/// The version glibc requires of objects that keep TLS descriptors, GCC's
/// `-mtls-dialect=gnu2` (`--gnu2-tls-tag`).
pub const GLIBC_ABI_GNU2_TLS: &[u8] = b"GLIBC_ABI_GNU2_TLS";

/// The needed shared library that defines `version`, for the
/// `GLIBC_ABI_*` dependencies glibc uses to refuse an object its loader is
/// too old for.
fn version_provider<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    needed: &Needed,
    version: &[u8],
) -> Option<usize> {
    refs.files.iter().enumerate().find_map(|(index, file)| {
        let shared = file.shared.as_ref()?;
        (needed.is_needed(index)
            && shared
                .elf
                .versions()
                .iter()
                .flatten()
                .any(|v| v.name == version && v.kind == VersionKind::Defined))
        .then_some(index)
    })
}

/// The `GLIBC_ABI_*` versions the output depends on, as GNU ld 2.46 adds
/// them: `DT_RELR` needs a loader that applies it, GNU TLS and TLS
/// descriptors need one whose `__tls_get_addr` and descriptor resolvers
/// are fixed. Each is added only when a needed library defines it, so a
/// link against an older libc is unaffected.
fn glibc_abi_versions<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    needed: &Needed,
    synth: &Synth,
    options: &LinkOptions,
) -> Vec<(usize, &'static [u8])> {
    let mut found = Vec::new();
    let mut want = |used: bool, version: &'static [u8]| {
        if used && let Some(file) = version_provider(refs, needed, version) {
            found.push((file, version));
        }
    };
    want(
        !synth.android_relr_tags && synth.relr_count() > 0,
        GLIBC_ABI_DT_RELR,
    );
    want(
        options.gnu_tls_tag && (!synth.tlsgd.is_empty() || synth.tlsld),
        GLIBC_ABI_GNU_TLS,
    );
    want(
        options.gnu2_tls_tag && !synth.tlsdesc.is_empty(),
        GLIBC_ABI_GNU2_TLS,
    );
    found
}

/// Whether a defined symbol's section made it into the output.
fn present<F: crate::elf::read::ElfFormat>(refs: &Refs<'_, '_, F>, id: SymbolId) -> bool {
    match refs.global_target(id, true).def {
        Def::Section { file, section, .. } => refs.sections.is_present_in(file, section),
        Def::Undefined { .. } => false,
        _ => true,
    }
}

/// Adds, for each imported weak data symbol, the strong symbol its shared
/// library defines at the same place (glibc's `__environ` for `environ`,
/// `__timezone` for `timezone`), as GNU ld does: it records a weak
/// definition's "real" alias as dynamic whenever the weak one is. `chosen`
/// is in symbol ID order and stays so.
fn with_strong_aliases<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    synth: &Synth,
    mut chosen: Vec<(SymbolId, bool)>,
) -> Vec<(SymbolId, bool)> {
    let symbols = refs.symbols;
    // (file, shndx, value, symbol) of each weak data import.
    let mut wanted: Vec<(usize, u16, u64, SymbolId)> = chosen
        .iter()
        .filter(|&&(id, defined)| !defined && synth.copy_of(id).is_none())
        .filter_map(|&(id, _)| {
            let def = symbols.definition(id);
            if def.kind != DefinitionKind::Shared {
                return None;
            }
            let shared = refs.files.get(def.file.index())?.shared.as_ref()?;
            let index = *shared.symbols.get(def.index as usize)?;
            let raw = shared.elf.symbols().get_raw(index as usize)?;
            (raw.binding() == STB_WEAK && !matches!(raw.kind(), STT_FUNC | STT_GNU_IFUNC))
                .then_some((def.file.index(), raw.st_shndx, raw.st_value, id))
        })
        .collect();
    if wanted.is_empty() {
        return chosen;
    }
    wanted.sort_unstable();
    let mut files: Vec<usize> = wanted.iter().map(|&(file, _, _, _)| file).collect();
    files.dedup();
    let mut added: Vec<SymbolId> = Vec::new();
    for file in files {
        let Some(shared) = refs.files.get(file).and_then(|f| f.shared.as_ref()) else {
            continue;
        };
        let ids = refs.resolution.symbol_ids(crate::ids::FileId::new(file));
        // The first strong symbol (by symbol index) at each wanted place.
        let mut found: Vec<(u16, u64)> = Vec::new();
        for (local, (&index, &id)) in shared.symbols.iter().zip(ids).enumerate() {
            if !matches!(
                shared.uses.get(local),
                Some(crate::symbols::SymbolUse::Definition { .. })
            ) || symbols.name(id).version().is_some()
            {
                continue;
            }
            let Some(raw) = shared.elf.symbols().get_raw(index as usize) else {
                continue;
            };
            let place = (raw.st_shndx, raw.st_value);
            if raw.binding() != STB_GLOBAL || found.contains(&place) {
                continue;
            }
            let key = (file, place.0, place.1);
            let from = wanted.partition_point(|&(f, shndx, value, _)| (f, shndx, value) < key);
            let weak: &[(usize, u16, u64, SymbolId)] = wanted.get(from..).unwrap_or_default();
            let count = weak
                .iter()
                .take_while(|&&(f, shndx, value, _)| (f, shndx, value) == key)
                .count();
            let weak = weak.get(..count).unwrap_or_default();
            if weak.is_empty() {
                continue;
            }
            found.push(place);
            let def = symbols.definition(id);
            if def.kind == DefinitionKind::Shared && def.file.index() == file {
                // The alias is referenced as its weak symbol is (GNU ld
                // copies the reference flags), which sets its binding.
                for &(_, _, _, weak) in weak {
                    let flags = symbols.flags(weak) & (REF_REGULAR | REF_REGULAR_STRONG);
                    symbols.set_flags(id, flags);
                }
                added.push(id);
            }
        }
    }
    if added.is_empty() {
        return chosen;
    }
    chosen.extend(added.into_iter().map(|id| (id, false)));
    chosen.sort_unstable_by_key(|&(id, _)| id);
    chosen.dedup_by_key(|&mut (id, _)| id);
    chosen
}

/// Plans the dynamic symbol table; see the [module documentation](self).
///
/// # Errors
///
/// Returns [`Error::Limit`] when tables exceed their formats.
pub fn plan<F: crate::elf::read::ElfFormat>(
    input: &PlanInput<'_, '_, '_, F>,
) -> Result<DynamicPlan> {
    let chosen = choose(input);
    plan_chosen(input, chosen)
}

/// What makes an imported symbol dynamic.
fn dynamic_needs() -> SymbolFlags {
    SymbolFlags::NEEDS_GOT
        | SymbolFlags::NEEDS_PLT
        | SymbolFlags::NEEDS_TLSGD
        | SymbolFlags::NEEDS_GOTTPOFF
        | SymbolFlags::NEEDS_TLSDESC
        | super::scan::NEEDS_GOTDTPOFF
        | SymbolFlags::NEEDS_DYNSYM
        | SymbolFlags::NEEDS_COPY_RELOC
}

/// PowerPC64 ELFv1: whether `id` is the code (a dot symbol) of a function
/// the output imports, which its descriptor's symbol stands for.
#[must_use]
pub fn is_import_code(symbols: &SymbolTable<'_>, id: SymbolId) -> bool {
    matches!(
        symbols.definition_kind(id),
        DefinitionKind::Shared | DefinitionKind::Undefined | DefinitionKind::Lazy
    ) && !symbols.flags(id).intersects(dynamic_needs())
        && super::arch::ppc64_dot::is_dot(symbols, id)
}

/// The symbols the dynamic symbol table holds, in symbol ID order, each
/// with whether the output defines it.
///
/// This is the first step of [`plan`]. It is separate because it sets
/// reference flags on strong aliases of weak imports, which the symbol
/// table plan reads: the rest of the plan does not, and can run beside it
/// (see `elf::link`).
#[must_use]
pub fn choose<F: crate::elf::read::ElfFormat>(
    input: &PlanInput<'_, '_, '_, F>,
) -> Vec<(SymbolId, bool)> {
    let refs = input.refs;
    let symbols = refs.symbols;
    let mode = input.mode;
    let options = input.options;
    if !mode.dynamic {
        return Vec::new();
    }
    let needs = dynamic_needs();
    // GNU ld records public address GOT entries in the dynamic symbol
    // table of executables on these targets, even when they bind locally.
    // Decide this after GC and the relocation scan. The GOT reference
    // should neither root a discarded section nor make it preemptible.
    let export_got = matches!(
        input.synth.arch,
        Arch::RiscV32 | Arch::RiscV64 | Arch::S390x
    ) && matches!(
        mode.kind,
        crate::args::OutputKind::Executable | crate::args::OutputKind::Pie
    );
    // (id, defined)
    let chosen: Vec<(SymbolId, bool)> = (0..symbols.len())
        .into_par_iter()
        .filter_map(|index| {
            let id = SymbolId::new(index);
            let flags = symbols.flags(id);
            let kind = symbols.definition_kind(id);
            if flags.contains(SymbolFlags::NEEDS_COPY_RELOC)
                || (kind == DefinitionKind::Shared && input.synth.copy_of(id).is_some())
            {
                return Some((id, true));
            }
            // PowerPC64 ELFv1: the dynamic linker knows functions by their
            // descriptors' symbols, never by their code's.
            if input.synth.arch == super::arch::Arch::Ppc64Be && is_import_code(symbols, id) {
                return None;
            }
            match kind {
                DefinitionKind::Shared => {
                    let referenced = flags.contains(REF_REGULAR)
                        && (!options.gc_sections || flags.contains(REF_LIVE));
                    let wanted = flags.intersects(needs)
                        || (referenced && !relaxed_tls_call(input.synth.arch, symbols, id));
                    wanted.then_some((id, false))
                }
                DefinitionKind::Undefined | DefinitionKind::Lazy => {
                    imports_undefined(flags, mode, options).then_some((id, false))
                }
                DefinitionKind::Regular | DefinitionKind::Weak | DefinitionKind::Common => {
                    let got = export_got
                        && flags.contains(SymbolFlags::NEEDS_GOT)
                        && matches!(merged_visibility(flags), STV_DEFAULT | STV_PROTECTED)
                        && symbols.definition(id).file != LINKER_FILE;
                    ((flags.contains(SymbolFlags::EXPORTED) || got) && present(refs, id))
                        .then_some((id, true))
                }
            }
        })
        .collect();
    with_strong_aliases(refs, input.synth, chosen)
}

/// Local and global occupy 0 and 1. Definitions and imports share the
/// remaining low 15 bits of each versym. Bit 15 marks a hidden version.
fn first_needed_version(definitions: usize, imports: usize) -> Result<u16> {
    let first = definitions.saturating_add(2);
    if first.saturating_add(imports) > usize::from(VERSYM_HIDDEN) {
        return Err(Error::Limit("too many symbol versions".into()));
    }
    u16::try_from(first).map_err(|_| Error::Limit("too many symbol versions".into()))
}

/// The rest of [`plan`], from the symbols [`choose`] picked.
///
/// # Errors
///
/// Returns [`Error::Limit`] when tables exceed their formats.
#[allow(clippy::too_many_lines)]
pub fn plan_chosen<F: crate::elf::read::ElfFormat>(
    input: &PlanInput<'_, '_, '_, F>,
    chosen: Vec<(SymbolId, bool)>,
) -> Result<DynamicPlan> {
    let refs = input.refs;
    let symbols = refs.symbols;
    let mode = input.mode;
    let options = input.options;
    let kind = input.synth.arch.kind();
    let mut plan = DynamicPlan {
        kind,
        ..DynamicPlan::default()
    };
    if !mode.dynamic {
        return Ok(plan);
    }
    plan.enabled = true;

    plan.entries.reserve(chosen.len());
    let mut exports: Vec<Entry> = Vec::new();
    for (id, defined) in chosen {
        // A canonical PLT entry gives an undefined symbol an address the
        // dynamic linker must find by hash, as GNU ld does.
        if defined || symbols.flags(id).contains(SymbolFlags::NEEDS_CANONICAL_PLT) {
            exports.push(Entry::Symbol(id));
        } else {
            plan.entries.push(Entry::Symbol(id));
        }
    }
    let version_script = input.exports.script.as_ref();
    if let Some(script) = version_script {
        for index in 0..script.defs.len() {
            let version = u16::try_from(index)
                .ok()
                .and_then(|i| i.checked_add(2))
                .ok_or_else(|| Error::Limit("too many symbol versions".into()))?;
            exports.push(Entry::Version(version));
        }
    }

    // Names.
    let entry_name = |entry: Entry| -> &[u8] {
        match entry {
            Entry::Symbol(id) => symbols.name(id).bytes(),
            Entry::Version(version) => version_script
                .and_then(|s| s.defs.get(usize::from(version).saturating_sub(2)))
                .map_or(&[][..], |d| d.name.as_slice()),
        }
    };
    let gnu = options.hash_style != HashStyle::Sysv;
    let sysv = options.hash_style != HashStyle::Gnu;
    plan.first_hashed = plan.entries.len();
    let nbuckets = bucket_count(exports.len(), true);
    let hashed = if gnu {
        let mut hashed: Vec<_> = exports
            .into_par_iter()
            .map(|entry| {
                let hash = gnu_hash(entry_name(entry));
                (hash, entry, hash.checked_rem(nbuckets).unwrap_or(0))
            })
            .collect();
        // Keys are unique, so an unstable sort orders like a stable one.
        hashed.par_sort_unstable_by_key(|&(_, entry, bucket)| {
            let key = match entry {
                Entry::Symbol(id) => (0u8, id.as_u32()),
                Entry::Version(v) => (1u8, u32::from(v)),
            };
            (bucket, key)
        });
        plan.entries
            .extend(hashed.iter().map(|&(_, entry, _)| entry));
        hashed
    } else {
        // A SysV-only table preserves the input order of the exports.
        plan.entries.extend(exports);
        Vec::new()
    };
    if u32::try_from(plan.entries.len().saturating_add(1)).is_err() {
        return Err(Error::Limit("too many dynamic symbols".into()));
    }
    plan.index = vec![0; symbols.len()];
    for (position, entry) in plan.entries.iter().enumerate() {
        if let Entry::Symbol(id) = entry
            && let Some(slot) = plan.index.get_mut(id.index())
        {
            *slot = u32::try_from(position.saturating_add(1)).unwrap_or(0);
        }
    }

    // The version each entry imports, looked up once and in parallel: the
    // needed versions and `.gnu.version` both walk every entry (150,000 for
    // clang, which exports its symbols).
    let imported: Vec<Option<(usize, &[u8])>> = plan
        .entries
        .par_iter()
        .map(|&entry| match entry {
            Entry::Symbol(id) => import_version(refs, id),
            Entry::Version(_) => None,
        })
        .collect();
    // Versions needed: (file, version name) in file order, then name.
    let mut need_list: Vec<(usize, &[u8])> = imported.iter().flatten().copied().collect();
    // glibc refuses an object whose loader is too old for it unless the
    // output names the matching `GLIBC_ABI_*` version, which its libc.so
    // defines for that purpose.
    need_list.extend(glibc_abi_versions(refs, input.needed, input.synth, options));
    need_list.sort_unstable();
    need_list.dedup();
    let verdef_count = version_script.map_or(0, |s| s.defs.len());
    let has_verdef = verdef_count > 0;
    let first_need_index = first_needed_version(verdef_count, need_list.len())?;
    let need_index = |file: usize, name: &[u8]| -> u16 {
        need_list
            .binary_search_by(|probe| probe.0.cmp(&file).then(probe.1.cmp(name)))
            .ok()
            .and_then(|at| u16::try_from(at).ok())
            .and_then(|at| at.checked_add(first_need_index))
            .unwrap_or(0)
    };
    let versioned = has_verdef || !need_list.is_empty();

    // String table: needed, soname, run path, symbol names, versions.
    let mut dynstr = StrTab::new();
    let mut needed_names = Vec::new();
    let mut depaudit: Vec<&[u8]> = options.depaudit.iter().map(String::as_bytes).collect();
    for (index, file) in refs.files.iter().enumerate() {
        let Some(shared) = &file.shared else { continue };
        let needed = input.needed.is_needed(index);
        if needed {
            needed_names.push(dynstr.add(&shared.needed_name)?);
        }
        // GNU ld collects a named DSO's DT_AUDIT even if --as-needed
        // removes its DT_NEEDED. DT_DEPAUDIT itself is not transitive.
        if needed || shared.needed_by.is_empty() {
            for entry in shared.elf.dynamic_entries().filter(|e| e.tag == DT_AUDIT) {
                depaudit.push(shared.elf.dynamic_string(entry.value)?);
            }
        }
    }
    let soname = match (&options.soname, mode.shared) {
        (Some(name), true) => Some(dynstr.add(name.as_bytes())?),
        _ => None,
    };
    let run_path_text: Vec<u8> = options
        .rpaths
        .iter()
        .map(|p| p.as_os_str().as_encoded_bytes())
        .collect::<Vec<_>>()
        .join(&b':');
    let run_path = if options.rpaths.is_empty() {
        None
    } else {
        Some(dynstr.add(&run_path_text)?)
    };
    let audit = audit_names(&mut dynstr, options.audit.iter().map(String::as_bytes))?;
    let depaudit = audit_names(&mut dynstr, depaudit.into_iter())?;
    let auxiliary: Vec<u32> = options
        .auxiliary
        .iter()
        .map(|a| dynstr.add(a.as_bytes()))
        .collect::<Result<_>>()?;
    let filters: Vec<u32> = options
        .filter
        .iter()
        .map(|f| dynstr.add(f.as_bytes()))
        .collect::<Result<_>>()?;
    let texts: Vec<&[u8]> = plan
        .entries
        .par_iter()
        .map(|&entry| entry_name(entry))
        .collect();
    // The hash tables need no string offset and the string table no hash:
    // they are built side by side (clang exports 150,000 symbols, and each
    // takes about the same time).
    let names_start = dynstr.data.len();
    let (names, hashes) = rayon::join(
        || dynstr.add_all(&texts),
        || -> Result<(Vec<u8>, Vec<u8>)> {
            let gnu_hash = if gnu {
                build_gnu_hash(&hashed, nbuckets, plan.first_hashed, kind)?
            } else {
                Vec::new()
            };
            let sysv_hash = if sysv {
                build_sysv_hash(&texts, kind, input.synth.arch.wide_sysv_hash())?
            } else {
                Vec::new()
            };
            Ok((gnu_hash, sysv_hash))
        },
    );
    drop(hashed);
    drop(texts);
    plan.names = names?;
    (plan.gnu_hash, plan.sysv_hash) = hashes?;

    // The version tables' strings, then the table is complete: names that
    // are tails of other names share their bytes.
    // The sort above makes each library's versions one contiguous run.
    let versions_by_file = || need_list.chunk_by(|a, b| a.0 == b.0);
    let needed_name_of = |file: usize| -> &[u8] {
        refs.files
            .get(file)
            .and_then(|f| f.shared.as_ref())
            .map_or(&[][..], |s| s.needed_name.as_slice())
    };
    for versions in versions_by_file() {
        if let Some(&(file, _)) = versions.first() {
            dynstr.add(needed_name_of(file))?;
            plan.verneed_count = plan.verneed_count.saturating_add(1);
        }
    }
    for &(_, name) in &need_list {
        dynstr.add(name)?;
    }
    let base_name = input.soname.as_deref().unwrap_or_default();
    if let Some(script) = version_script
        && has_verdef
    {
        dynstr.add(base_name)?;
        for def in &script.defs {
            dynstr.add(&def.name)?;
            for parent in &def.parents {
                dynstr.add(parent)?;
            }
        }
    }
    let merged = dynstr.tail_merge()?;
    let string = |text: &[u8]| -> u32 { dynstr.lookup(text).map_or(0, |o| merged.offset(o)) };
    merged.remap_names(&mut plan.names, names_start);
    let moved =
        |offsets: Vec<u32>| -> Vec<u32> { offsets.into_iter().map(|o| merged.offset(o)).collect() };
    let needed_names = moved(needed_names);
    let auxiliary = moved(auxiliary);
    let filters = moved(filters);
    let soname = soname.map(|o| merged.offset(o));
    let run_path = run_path.map(|o| merged.offset(o));
    let audit = audit.map(|o| merged.offset(o));
    let depaudit = depaudit.map(|o| merged.offset(o));

    // `.gnu.version`.
    if versioned {
        plan.versym = Vec::with_capacity(plan.entries.len().saturating_add(1));
        plan.versym.push(0);
        let exports = input.exports;
        plan.versym
            .par_extend(plan.entries.par_iter().zip(&imported).map(
                |(&entry, &imported)| match entry {
                    Entry::Version(version) => version,
                    Entry::Symbol(id) => {
                        let def_kind = symbols.definition_kind(id);
                        if let Some((file, name)) = imported {
                            need_index(file, name)
                        } else if matches!(def_kind, DefinitionKind::Shared)
                            || !matches!(
                                def_kind,
                                DefinitionKind::Regular
                                    | DefinitionKind::Weak
                                    | DefinitionKind::Common
                            )
                        {
                            0
                        } else {
                            match exports.version(id) {
                                0 => VER_NDX_GLOBAL,
                                v => v,
                            }
                        }
                    }
                },
            ));
    }

    // `.gnu.version_r`.
    if !need_list.is_empty() {
        let mut data = Vec::new();
        let mut groups = versions_by_file().peekable();
        let mut index = first_need_index;
        while let Some(versions) = groups.next() {
            let Some(&(file, _)) = versions.first() else {
                continue;
            };
            let file_name = needed_name_of(file);
            let count = u16::try_from(versions.len())
                .map_err(|_| Error::Limit("too many needed versions".into()))?;
            let next = if groups.peek().is_none() {
                0u32
            } else {
                u32::from(count).saturating_mul(16).saturating_add(16)
            };
            data.extend_from_slice(&e16(kind, 1));
            data.extend_from_slice(&e16(kind, count));
            data.extend_from_slice(&e32(kind, string(file_name)));
            data.extend_from_slice(&e32(kind, 16));
            data.extend_from_slice(&e32(kind, next));
            for (position, &(_, name)) in versions.iter().enumerate() {
                let last = position.saturating_add(1) == versions.len();
                data.extend_from_slice(&e32(kind, sysv_hash(name)));
                data.extend_from_slice(&e16(kind, 0));
                data.extend_from_slice(&e16(kind, index));
                index = index.saturating_add(1);
                data.extend_from_slice(&e32(kind, string(name)));
                data.extend_from_slice(&e32(kind, if last { 0 } else { 16 }));
            }
        }
        plan.verneed = data;
    }

    // `.gnu.version_d`.
    if let Some(script) = version_script
        && has_verdef
    {
        // The DSO's base name comes first. Borrow parent names from
        // the script and resolve their offsets while writing each record.
        let defs = std::iter::once((VER_FLG_BASE, base_name, &[][..])).chain(
            script
                .defs
                .iter()
                .map(|def| (0, def.name.as_slice(), def.parents.as_slice())),
        );
        let count = script.defs.len().saturating_add(1);
        plan.verdef_count = u64::try_from(count).unwrap_or(u64::MAX);
        let mut data = Vec::new();
        for (position, (flags, name, parents)) in defs.enumerate() {
            let index = u16::try_from(position.saturating_add(1))
                .map_err(|_| Error::Limit("too many symbol versions".into()))?;
            let aux_count = parents.len().saturating_add(1);
            let cnt = u16::try_from(aux_count)
                .map_err(|_| Error::Limit("too many version parents".into()))?;
            let size = 20u32.saturating_add(u32::from(cnt).saturating_mul(8));
            let last = position.saturating_add(1) == count;
            data.extend_from_slice(&e16(kind, 1));
            data.extend_from_slice(&e16(kind, flags));
            data.extend_from_slice(&e16(kind, index));
            data.extend_from_slice(&e16(kind, cnt));
            data.extend_from_slice(&e32(kind, sysv_hash(name)));
            data.extend_from_slice(&e32(kind, 20));
            data.extend_from_slice(&e32(kind, if last { 0 } else { size }));
            let names = std::iter::once(name)
                .chain(parents.iter().map(Vec::as_slice))
                .map(string);
            for (aux, offset) in names.enumerate() {
                let last_aux = aux.saturating_add(1) == aux_count;
                data.extend_from_slice(&e32(kind, offset));
                data.extend_from_slice(&e32(kind, if last_aux { 0 } else { 8 }));
            }
        }
        plan.verdef = data;
    }

    plan.dynstr = merged.data;

    if input.synth.arch == Arch::AArch64 {
        let entry_ids: Vec<Option<SymbolId>> = plan
            .entries
            .iter()
            .map(|entry| match entry {
                Entry::Symbol(id) => Some(*id),
                Entry::Version(_) => None,
            })
            .collect();
        plan.other =
            crate::elf::arch::aarch64::variant_pcs_marks(refs, input.synth.arch, &entry_ids);
    }

    plan.dynamic = dynamic_entries(
        input,
        &plan,
        &DynamicStrings {
            needed: needed_names,
            soname,
            run_path,
            auxiliary,
            filters,
            audit,
            depaudit,
        },
    );
    Ok(plan)
}

/// String offsets `.dynamic` needs.
struct DynamicStrings {
    needed: Vec<u32>,
    soname: Option<u32>,
    run_path: Option<u32>,
    auxiliary: Vec<u32>,
    filters: Vec<u32>,
    audit: Option<u32>,
    depaudit: Option<u32>,
}

/// GNU ld joins audit options in order. Each value can itself contain
/// colons. Skip a value already present at component boundaries without
/// removing duplicates inside a value supplied by the caller.
fn audit_names<'a>(
    strings: &mut StrTab,
    mut names: impl Iterator<Item = &'a [u8]>,
) -> Result<Option<u32>> {
    let Some(first) = names.next() else {
        return Ok(None);
    };
    let mut list = first.to_vec();
    for name in names {
        let mut suffix = list.as_slice();
        loop {
            if suffix
                .strip_prefix(name)
                .is_some_and(|tail| tail.is_empty() || tail.starts_with(b":"))
            {
                break;
            }
            let Some(at) = suffix.iter().position(|&b| b == b':') else {
                list.push(b':');
                list.extend_from_slice(name);
                break;
            };
            suffix = suffix.get(at.saturating_add(1)..).unwrap_or_default();
        }
    }
    strings.add(&list).map(Some)
}

fn build_gnu_hash(
    hashed: &[(u32, Entry, u32)],
    nbuckets: u32,
    symoffset: usize,
    kind: ElfKind,
) -> Result<Vec<u8>> {
    let too_big = || Error::Limit("GNU hash table too large".into());
    let count = hashed.len();
    let bits = count.saturating_mul(12);
    // One bloom word is address-sized: 64 bits in ELF64, 32 in ELF32.
    let word_bits = u32::try_from(kind.word_size())
        .unwrap_or(8)
        .saturating_mul(8)
        .max(1);
    let mask_words = bits
        .checked_div(word_bits as usize)
        .unwrap_or(1)
        .max(1)
        .next_power_of_two();
    let mask_words32 = u32::try_from(mask_words).map_err(|_| too_big())?;
    let shift = 26u32;
    let mut bloom = vec![0u64; mask_words];
    let mut buckets = vec![0u32; nbuckets as usize];
    let symoffset32 = u32::try_from(symoffset.saturating_add(1)).map_err(|_| too_big())?;
    for (position, &(hash, _, bucket)) in hashed.iter().enumerate() {
        let word = hash
            .checked_div(word_bits)
            .and_then(|w| w.checked_rem(mask_words32))
            .unwrap_or(0);
        if let Some(slot) = bloom.get_mut(word as usize) {
            let bit = |h: u32| 1u64 << h.checked_rem(word_bits).unwrap_or(0);
            *slot |= bit(hash) | bit(hash >> shift);
        }
        let dynsym_index = u32::try_from(position)
            .ok()
            .and_then(|p| p.checked_add(symoffset32))
            .ok_or_else(too_big)?;
        if let Some(slot) = buckets.get_mut(bucket as usize)
            && *slot == 0
        {
            *slot = dynsym_index;
        }
    }
    let word_size = usize::try_from(kind.word_size()).unwrap_or(8);
    let mut data = Vec::with_capacity(
        16usize
            .saturating_add(mask_words.saturating_mul(word_size))
            .saturating_add((nbuckets as usize).saturating_mul(4))
            .saturating_add(count.saturating_mul(4)),
    );
    data.extend_from_slice(&e32(kind, nbuckets));
    data.extend_from_slice(&e32(kind, symoffset32));
    data.extend_from_slice(&e32(kind, mask_words32));
    data.extend_from_slice(&e32(kind, shift));
    with_format!(kind, |F| {
        for word in &bloom {
            data.extend_from_slice(F::encode_word(*word).as_bytes());
        }
    });
    for bucket in buckets {
        data.extend_from_slice(&e32(kind, bucket));
    }
    // The bucket ids are already in order. Write chains straight into
    // the final table, setting bit zero on the last entry in each bucket.
    for (position, &(hash, _, bucket)) in hashed.iter().enumerate() {
        let last = hashed
            .get(position.saturating_add(1))
            .is_none_or(|&(_, _, next)| next != bucket);
        let chain = if last { hash | 1 } else { hash & !1 };
        data.extend_from_slice(&e32(kind, chain));
    }
    Ok(data)
}

/// GNU ld's bucket count for `.hash` and `.gnu.hash` (`compute_bucket_count`
/// without `-O`): the largest size of a fixed prime table below which the
/// symbol count stays, at least 2 for `.gnu.hash`.
fn bucket_count(symbols: usize, gnu: bool) -> u32 {
    const SIZES: [u32; 16] = [
        1, 3, 17, 37, 67, 97, 131, 197, 263, 521, 1031, 2053, 4099, 8209, 16411, 32771,
    ];
    let mut best = 1;
    for (index, &size) in SIZES.iter().enumerate() {
        best = size;
        match SIZES.get(index.saturating_add(1)) {
            Some(&next) if (next as usize) <= symbols => {}
            _ => break,
        }
    }
    if gnu { best.max(2) } else { best }
}

/// Builds `.hash`. Its entries are four bytes wide, except on s390x,
/// where the ABI (and GNU ld's `s390_elf64_size_info`) makes them eight
/// (`wide`).
fn build_sysv_hash(names: &[&[u8]], kind: ElfKind, wide: bool) -> Result<Vec<u8>> {
    let too_big = || Error::Limit("hash table too large".into());
    let nchain = u32::try_from(names.len().saturating_add(1)).map_err(|_| too_big())?;
    let nbucket = bucket_count(names.len(), false);
    let mut buckets = vec![0u32; nbucket as usize];
    let mut chains = vec![0u32; nchain as usize];
    for (position, name) in names.iter().enumerate() {
        let index = u32::try_from(position.saturating_add(1)).map_err(|_| too_big())?;
        let bucket = sysv_hash(name).checked_rem(nbucket).unwrap_or(0) as usize;
        if let (Some(head), Some(chain)) = (buckets.get_mut(bucket), chains.get_mut(index as usize))
        {
            *chain = *head;
            *head = index;
        }
    }
    let entry = if wide { 8usize } else { 4 };
    let mut data = Vec::with_capacity(
        entry.saturating_mul(2).saturating_add(
            (nbucket as usize)
                .saturating_add(nchain as usize)
                .saturating_mul(entry),
        ),
    );
    let push = |data: &mut Vec<u8>, value: u32| {
        if wide {
            data.extend_from_slice(&e64(kind, u64::from(value)));
        } else {
            data.extend_from_slice(&e32(kind, value));
        }
    };
    push(&mut data, nbucket);
    push(&mut data, nchain);
    for value in buckets.into_iter().chain(chains) {
        push(&mut data, value);
    }
    Ok(data)
}

/// The symbol `name` if a regular object defines it and it is in the
/// output.
fn defined_symbol<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    name: &[u8],
) -> Option<SymbolId> {
    let id = refs
        .symbols
        .lookup(&crate::symbols::SymbolName::new(name))?;
    matches!(
        refs.symbols.definition_kind(id),
        DefinitionKind::Regular | DefinitionKind::Weak
    )
    .then_some(id)
    .filter(|&id| present(refs, id))
}

fn dynamic_entries<F: crate::elf::read::ElfFormat>(
    input: &PlanInput<'_, '_, '_, F>,
    plan: &DynamicPlan,
    strings: &DynamicStrings,
) -> Vec<(i64, DynValue)> {
    use DynValue::{Address, OutputAddress, OutputSize, Size, Value};
    let options = input.options;
    let mode = input.mode;
    let synth = input.synth;
    let refs = input.refs;
    let rel = synth.arch.uses_rel();
    let mut entries = Vec::new();
    for &needed in &strings.needed {
        entries.push((DT_NEEDED, Value(u64::from(needed))));
    }
    // The order is GNU ld's, which tools that list the section show
    // (`readelf -d`): the generic tags of `bfd_elf_size_dynamic_sections`,
    // the backend's, then versions, flags and the relative relocations.
    if let Some(soname) = strings.soname {
        entries.push((DT_SONAME, Value(u64::from(soname))));
    }
    let symbolic = options.symbolic == crate::args::SymbolicMode::All && mode.shared;
    if symbolic {
        entries.push((DT_SYMBOLIC, Value(0)));
    }
    if let Some(run_path) = strings.run_path {
        let tag = if options.new_dtags == Some(false) {
            DT_RPATH
        } else {
            DT_RUNPATH
        };
        entries.push((tag, Value(u64::from(run_path))));
    }
    for &filter in &strings.filters {
        entries.push((DT_FILTER, Value(u64::from(filter))));
    }
    for &aux in &strings.auxiliary {
        entries.push((DT_AUXILIARY, Value(u64::from(aux))));
    }
    if let Some(audit) = strings.audit {
        entries.push((DT_AUDIT, Value(u64::from(audit))));
    }
    if let Some(depaudit) = strings.depaudit {
        entries.push((DT_DEPAUDIT, Value(u64::from(depaudit))));
    }
    let init = options.init.as_deref().unwrap_or("_init");
    if let Some(id) = defined_symbol(refs, init.as_bytes()) {
        entries.push((DT_INIT, DynValue::Symbol(id)));
    }
    let fini = options.fini.as_deref().unwrap_or("_fini");
    if let Some(id) = defined_symbol(refs, fini.as_bytes()) {
        entries.push((DT_FINI, DynValue::Symbol(id)));
    }
    if mode.executable() && (input.has_output)(b".preinit_array") {
        entries.push((DT_PREINIT_ARRAY, OutputAddress(b".preinit_array")));
        entries.push((DT_PREINIT_ARRAYSZ, OutputSize(b".preinit_array")));
    }
    if (input.has_output)(b".init_array") {
        entries.push((DT_INIT_ARRAY, OutputAddress(b".init_array")));
        entries.push((DT_INIT_ARRAYSZ, OutputSize(b".init_array")));
    }
    if (input.has_output)(b".fini_array") {
        entries.push((DT_FINI_ARRAY, OutputAddress(b".fini_array")));
        entries.push((DT_FINI_ARRAYSZ, OutputSize(b".fini_array")));
    }
    if !plan.sysv_hash.is_empty() {
        entries.push((DT_HASH, Address(Synthetic::Hash)));
    }
    if !plan.gnu_hash.is_empty() {
        entries.push((DT_GNU_HASH, Address(Synthetic::GnuHash)));
    }
    entries.push((DT_STRTAB, Address(Synthetic::DynStr)));
    entries.push((DT_SYMTAB, Address(Synthetic::DynSym)));
    entries.push((DT_STRSZ, Size(Synthetic::DynStr)));
    entries.push((DT_SYMENT, Value(plan.kind.sym_size())));
    if mode.executable() && !options.read_only_dynamic {
        entries.push((DT_DEBUG, Value(0)));
    }
    // `-z mark-plt`: the PLT that `JUMP_SLOT` relocations point into.
    if options.mark_plt && synth.arch.has_mark_plt() {
        use crate::elf::read::consts::x86_64::{DT_X86_64_PLT, DT_X86_64_PLTENT, DT_X86_64_PLTSZ};
        let flags = synth.plt_flags();
        let part = if flags.landing_pad {
            Synthetic::PltSec
        } else {
            Synthetic::Plt
        };
        if synth.size_align(part).0 > 0 {
            entries.push((DT_X86_64_PLT, Address(part)));
            entries.push((DT_X86_64_PLTSZ, Size(part)));
            entries.push((DT_X86_64_PLTENT, Value(synth.arch.plt_entry_size(flags))));
        }
    }
    // GNU ld's x86 backends add `DT_PLTGOT` only with a PLT: `.got.plt`
    // exists whenever PIC code names `_GLOBAL_OFFSET_TABLE_` (i386) or
    // anything needs a GOT (x32).
    let pltgot = !matches!(
        synth.arch,
        crate::elf::arch::Arch::I386 | crate::elf::arch::Arch::X32
    ) || synth.size_align(Synthetic::Plt).0 > 0;
    // `DT_PLTGOT` names the dynamic linker's reserved words, which on
    // s390x are at the start of `.got` when `.got.plt` does not come
    // first (see `crate::elf::arch::s390x`).
    let reserved = if synth.got_plt_reserved > 0 {
        Some(Synthetic::GotPlt)
    } else if synth.got_header > 0 && synth.arch == crate::elf::arch::Arch::S390x {
        Some(Synthetic::Got)
    } else {
        None
    };
    if let Some(part) = reserved
        && pltgot
    {
        entries.push((DT_PLTGOT, Address(part)));
    }
    if synth.size_align(Synthetic::RelaPlt).0 > 0 {
        entries.push((DT_PLTRELSZ, Size(Synthetic::RelaPlt)));
        let pltrel = if rel {
            crate::elf::read::consts::DT_REL
        } else {
            crate::elf::read::consts::DT_RELA
        };
        entries.push((DT_PLTREL, Value(pltrel as u64)));
        entries.push((DT_JMPREL, Address(Synthetic::RelaPlt)));
        // A lazily bound call to a function with a variant calling
        // convention: the dynamic linker binds those at load time.
        let variant = crate::elf::arch::aarch64::STO_AARCH64_VARIANT_PCS;
        if synth.plt.iter().any(
            |owner| matches!(owner, super::synth::Owner::Global(id) if plan.other_of(id) & variant != 0),
        ) {
            entries.push((
                crate::elf::arch::aarch64::DT_AARCH64_VARIANT_PCS,
                Value(0),
            ));
        }
        if let Some(offset) = synth.arch.glink_offset() {
            entries.push((
                crate::elf::read::consts::ppc64::DT_PPC64_GLINK,
                DynValue::AddressPlus(Synthetic::Plt, offset),
            ));
        }
    }
    // PowerPC64 `--plt-localentry`: calls that do not save `r2` cannot be
    // bound lazily, as the dynamic linker's resolver changes it (GNU ld's
    // output crashes at the first such call unless `LD_BIND_NOW` is set).
    let keeps_toc = synth.arch == crate::elf::arch::Arch::Ppc64
        && synth.ppc64_plt.localentry
        && synth.plt.iter().any(|owner| {
            matches!(owner, super::synth::Owner::Global(id)
                if super::arch::ppc64::keeps_toc(&input.refs.global_target(id, false)))
        });
    let bind_now = options.bind_now || keeps_toc;
    // ELFv1: no `DT_PPC64_OPD`/`DT_PPC64_OPDSZ`. GNU ld writes them only
    // when built without `.opd` relocations, which no distribution does.
    // lld writes `DT_PPC64_OPT` into every ELFv2 output.
    if synth.arch == crate::elf::arch::Arch::Ppc64 {
        use crate::elf::read::consts::ppc64::{PPC64_OPT_LOCALENTRY, PPC64_OPT_MULTI_TOC};
        let mut options = 0;
        if input.scan.multi_toc() || !synth.toc.is_empty() {
            options |= PPC64_OPT_MULTI_TOC;
        }
        // The dynamic linker then checks that the functions it binds keep
        // `r2`, as those seen here do.
        if keeps_toc {
            options |= PPC64_OPT_LOCALENTRY;
        }
        entries.push((
            crate::elf::read::consts::ppc64::DT_PPC64_OPT,
            Value(options),
        ));
    }
    if synth.rela_dyn_count() > 0 {
        if rel {
            use crate::elf::read::consts::{DT_REL, DT_RELENT, DT_RELSZ};
            entries.push((DT_REL, Address(Synthetic::RelaDyn)));
            entries.push((DT_RELSZ, Size(Synthetic::RelaDyn)));
            entries.push((DT_RELENT, Value(plan.kind.rel_size())));
        } else {
            entries.push((DT_RELA, Address(Synthetic::RelaDyn)));
            entries.push((DT_RELASZ, Size(Synthetic::RelaDyn)));
            entries.push((DT_RELAENT, Value(plan.kind.rela_size())));
        }
    }
    let text = input.scan.text_relocs();
    if text {
        entries.push((DT_TEXTREL, Value(0)));
    }
    if synth.plt_entries() > 0 || !synth.plt_got.is_empty() {
        entries.extend(
            crate::elf::arch::aarch64::plt_dynamic_tags(synth.arch, synth.plt_flags())
                .map(|tag| (tag, Value(0))),
        );
    }
    if let Some(request) = synth.memtag {
        entries.extend(
            request
                .dynamic_tags()
                .map(|(tag, value)| (tag, Value(value))),
        );
    }
    if crate::elf::arch::riscv::plt_has_variant_cc(synth, refs) {
        entries.push((crate::elf::arch::riscv::DT_RISCV_VARIANT_CC, Value(0)));
    }
    if plan.verdef_count > 0 {
        entries.push((DT_VERDEF, Address(Synthetic::VerDef)));
        entries.push((DT_VERDEFNUM, Value(plan.verdef_count)));
    }
    let z = &options.dynamic_flags;
    let mut flags = 0u64;
    if z.origin {
        flags |= DF_ORIGIN;
    }
    if symbolic {
        flags |= DF_SYMBOLIC;
    }
    if text {
        flags |= DF_TEXTREL;
    }
    if bind_now {
        flags |= DF_BIND_NOW;
    }
    if mode.shared && input.scan.static_tls() {
        flags |= DF_STATIC_TLS;
    }
    if flags != 0 {
        entries.push((DT_FLAGS, Value(flags)));
    }
    let mut flags_1 = 0u64;
    for (on, bit) in [
        (bind_now, DF_1_NOW),
        (mode.pic && mode.executable(), DF_1_PIE),
        (z.nodelete, DF_1_NODELETE),
        (z.nodlopen, DF_1_NOOPEN),
        (z.nodump, DF_1_NODUMP),
        (z.initfirst, DF_1_INITFIRST),
        (z.interpose, DF_1_INTERPOSE),
        (z.global, DF_1_GLOBAL),
        (z.global_audit, DF_1_GLOBAUDIT),
        (z.nodefaultlib, DF_1_NODEFLIB),
        (z.loadfltr, DF_1_LOADFLTR),
        (z.origin, DF_1_ORIGIN),
        (z.singleton, DF_1_SINGLETON),
        (z.group, DF_1_GROUP),
    ] {
        if on {
            flags_1 |= bit;
        }
    }
    if flags_1 != 0 {
        entries.push((DT_FLAGS_1, Value(flags_1)));
    }
    if plan.verneed_count > 0 {
        entries.push((DT_VERNEED, Address(Synthetic::VerNeed)));
        entries.push((DT_VERNEEDNUM, Value(plan.verneed_count)));
    }
    if !plan.versym.is_empty() {
        entries.push((DT_VERSYM, Address(Synthetic::VerSym)));
    }
    let relative = synth.relative_count();
    let relative_tag = options.combine_relocs && relative > 0;
    if relative_tag {
        let count = if rel {
            crate::elf::read::consts::DT_RELCOUNT
        } else {
            DT_RELACOUNT
        };
        entries.push((count, Value(relative)));
    }
    if synth.relr_count() > 0 {
        use crate::elf::read::consts::{DT_ANDROID_RELR, DT_ANDROID_RELRENT, DT_ANDROID_RELRSZ};
        let (address, size, entry_size) = if synth.android_relr_tags {
            (DT_ANDROID_RELR, DT_ANDROID_RELRSZ, DT_ANDROID_RELRENT)
        } else {
            (DT_RELR, DT_RELRSZ, DT_RELRENT)
        };
        entries.push((address, Address(Synthetic::RelrDyn)));
        entries.push((size, Size(Synthetic::RelrDyn)));
        entries.push((entry_size, Value(plan.kind.word_size())));
    }
    // GNU ld sizes `.dynamic` before it knows the relative count: room for
    // the tags known then, the null tag and the spare entries (five by
    // default). `DT_RELACOUNT` then takes the first null entry, and the
    // `DT_RELR` tags reserved for relative relocations of which none could
    // be packed are left null. One null entry always ends the table, which
    // GNU ld leaves out with no spare entries and a relative count.
    let spare = options.spare_dynamic_tags.unwrap_or(5).min(64);
    let unused_relr = if synth.relr && synth.relr_count() == 0 && relative > 0 {
        3
    } else {
        0
    };
    let nulls = spare
        .saturating_add(1)
        .saturating_add(unused_relr)
        .saturating_sub(u64::from(relative_tag))
        .max(1);
    for _ in 0..nulls {
        entries.push((DT_NULL, Value(0)));
    }
    entries
}

fn put_sym<F: ElfFormat>(
    out: &mut [u8],
    name: u32,
    info: u8,
    other: u8,
    shndx: u16,
    value: u64,
    size: u64,
) {
    let Some(entry) = out.get_mut(..<F::Sym as RawRecord>::SIZE) else {
        return;
    };
    let symbol = RawSymbol {
        st_name: name,
        st_info: info,
        st_other: other,
        st_shndx: shndx,
        st_value: value,
        st_size: size,
    };
    entry.copy_from_slice(F::encode_sym(&symbol).as_bytes());
}

/// The output section header index holding `address`, or `SHN_ABS`.
pub fn shndx_of_address<F: crate::elf::read::ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    address: u64,
) -> u16 {
    let sections = &addresses.layout.sections;
    sections
        .iter()
        .position(|s| s.is_alloc() && s.addr <= address && address < s.addr.saturating_add(s.size))
        .or_else(|| {
            // Past the end of a section (`_end`): the last section before it.
            sections
                .iter()
                .rposition(|s| s.is_alloc() && s.addr <= address && s.addr != 0)
        })
        .and_then(|p| u16::try_from(p.saturating_add(1)).ok())
        .unwrap_or(SHN_ABS)
}

/// Writes `.dynsym`.
pub fn write_dynsym<F: ElfFormat>(
    plan: &DynamicPlan,
    addresses: &Addresses<'_, '_, F>,
    out: &mut [u8],
) {
    let refs = &addresses.refs;
    let symbols = refs.symbols;
    let entry_size = <F::Sym as RawRecord>::SIZE.max(1);
    if out.len() < entry_size {
        return;
    }
    let (null, rest) = out.split_at_mut(entry_size);
    null.fill(0);
    let common_info = addresses.commons.symbol_info(addresses.layout);
    rest.par_chunks_exact_mut(entry_size)
        .zip(plan.entries.par_iter())
        .zip(plan.names.par_iter())
        .enumerate()
        .for_each(|(position, ((slot, &entry), &name))| {
            // The architecture's own `st_other` bits, beside the visibility.
            let marks = plan.other.get(position).copied().unwrap_or(0);
            let id = match entry {
                Entry::Version(_) => {
                    put_sym::<F>(
                        slot,
                        name,
                        (STB_GLOBAL << 4) | STT_OBJECT,
                        STV_DEFAULT,
                        SHN_ABS,
                        0,
                        0,
                    );
                    return;
                }
                Entry::Symbol(id) => id,
            };
            let flags = symbols.flags(id);
            let value = addresses.globals.get(id.index()).copied().unwrap_or(0);
            let visibility = match merged_visibility(flags) {
                STV_PROTECTED => STV_PROTECTED,
                _ => STV_DEFAULT,
            };
            let target = refs.global_target(id, true);
            let raw = target.raw.unwrap_or_default();
            // RISC-V keeps `STO_RISCV_VARIANT_CC`, which tells the dynamic
            // linker not to bind the symbol lazily. PowerPC64 ELFv2 keeps
            // the local entry point, also of what a shared library defines.
            let arch_other = if addresses.synth.arch == Arch::Ppc64 {
                raw.st_other & crate::elf::read::consts::ppc64::STO_PPC64_LOCAL_MASK
            } else {
                crate::elf::arch::riscv::dynamic_st_other(addresses.synth, id, raw.st_other)
            };
            let copy = addresses.synth.copy_of(id).is_some();
            let import = match target.def {
                Def::Shared(_) => !copy,
                Def::Undefined { .. } => true,
                _ => false,
            };
            if import {
                let binding = if flags.contains(REF_REGULAR_STRONG) {
                    STB_GLOBAL
                } else {
                    STB_WEAK
                };
                // An imported IFUNC is a plain function to its users.
                let kind = match (target.def, raw.kind()) {
                    (Def::Shared(_), STT_GNU_IFUNC) => STT_FUNC,
                    (Def::Shared(_), kind) => kind,
                    _ => undefined_type(flags),
                };
                let canonical = flags.contains(SymbolFlags::NEEDS_CANONICAL_PLT);
                // The address is then that of a PowerPC64 global entry
                // stub, which has one entry point.
                let stub = canonical && addresses.synth.arch == Arch::Ppc64;
                put_sym::<F>(
                    slot,
                    name,
                    (binding << 4) | kind,
                    STV_DEFAULT | if stub { 0 } else { arch_other } | marks,
                    SHN_UNDEF,
                    if canonical { value } else { 0 },
                    0,
                );
                return;
            }
            let arch_other = match (addresses.synth.arch, target.def) {
                (crate::elf::arch::Arch::Ppc64, Def::Section { .. }) if !copy => {
                    raw.st_other & crate::elf::arch::ppc64::STO_PPC64_LOCAL_MASK
                }
                _ => arch_other,
            };
            let (binding, kind, size, shndx) = match target.def {
                // A copy keeps the library definition's binding, as in GNU ld.
                _ if copy => (
                    raw.binding(),
                    raw.kind(),
                    raw.st_size,
                    shndx_of_address(addresses, value),
                ),
                // By section rather than by address: a symbol in a
                // non-allocated section (rustc's `rust_metadata_*` in
                // `.rustc`) has no address but keeps its section, as in GNU ld.
                Def::Section {
                    file,
                    section,
                    value: offset,
                } => (
                    raw.binding(),
                    super::arch::ppc64_elfv1::symbol_type(refs, &target, raw.kind()),
                    addresses.symbol_size(file, section, offset, raw.st_size),
                    match super::symtab::shndx_for(addresses, file, section) {
                        SHN_UNDEF | SHN_ABS => shndx_of_address(addresses, value),
                        shndx => shndx,
                    },
                ),
                Def::Absolute(_) => (raw.binding(), raw.kind(), raw.st_size, SHN_ABS),
                Def::Common(_) => {
                    let (kind, shndx) = common_info(id);
                    (
                        STB_GLOBAL,
                        kind,
                        symbols.definition(id).aux & !super::resolve::AUX_COMDAT,
                        shndx,
                    )
                }
                Def::Linker(_) => {
                    let absolute = flags.contains(super::defined::ABSOLUTE);
                    (
                        STB_GLOBAL,
                        STT_NOTYPE,
                        0,
                        if absolute {
                            SHN_ABS
                        } else {
                            shndx_of_address(addresses, value)
                        },
                    )
                }
                Def::Shared(_) | Def::Undefined { .. } => (STB_GLOBAL, STT_NOTYPE, 0, SHN_UNDEF),
            };
            // A TLS symbol's value is its offset in the TLS template.
            let value = if kind == STT_TLS {
                value.wrapping_sub(addresses.layout.tls.map_or(0, |t| t.start))
            } else {
                value
            };
            put_sym::<F>(
                slot,
                name,
                (addresses.synth.output_binding(binding) << 4) | kind,
                visibility | arch_other | marks,
                shndx,
                value,
                size,
            );
        });
}

/// Writes `.dynamic`.
pub fn write_dynamic<F: ElfFormat>(
    plan: &DynamicPlan,
    addresses: &Addresses<'_, '_, F>,
    out: &mut [u8],
) {
    let layout = addresses.layout;
    let output = |name: &[u8]| layout.by_name(name).map_or((0, 0), |s| (s.addr, s.size));
    let entry_size = <F::Dyn as RawRecord>::SIZE.max(1);
    for ((tag, value), slot) in plan.dynamic.iter().zip(out.chunks_exact_mut(entry_size)) {
        let value = match *value {
            DynValue::Value(v) => v,
            DynValue::Address(kind) => layout.synthetic(kind).map_or(0, |(addr, ..)| addr),
            DynValue::Size(kind) => layout.synthetic(kind).map_or(0, |(_, _, size)| size),
            DynValue::OutputAddress(name) => output(name).0,
            DynValue::OutputSize(name) => output(name).1,
            DynValue::Symbol(id) => addresses.globals.get(id.index()).copied().unwrap_or(0),
            DynValue::AddressPlus(kind, offset) => layout
                .synthetic(kind)
                .map_or(0, |(addr, ..)| addr.wrapping_add(offset)),
        };
        slot.copy_from_slice(F::encode_dyn(&DynEntry { tag: *tag, value }).as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definitions_and_imports_share_the_version_index_space() {
        assert_eq!(first_needed_version(0, 0).unwrap(), 2);
        assert_eq!(first_needed_version(32_765, 1).unwrap(), 32_767);
        assert!(first_needed_version(32_766, 0).is_ok());
        assert!(first_needed_version(32_765, 2).is_err());
        assert!(first_needed_version(0, 32_767).is_err());
        assert!(first_needed_version(1, usize::MAX).is_err());
    }

    #[test]
    fn add_all_matches_adding_one_by_one() {
        // Duplicates within the batch, strings present before it, empty
        // strings, and enough strings for several parallel tasks.
        let mut texts: Vec<Vec<u8>> = Vec::new();
        for i in 0..20_000u32 {
            texts.push(format!("sym{}", i % 7_001).into_bytes());
            if i % 97 == 0 {
                texts.push(Vec::new());
                texts.push(b"libc.so.6".to_vec());
            }
        }
        let refs: Vec<&[u8]> = texts.iter().map(Vec::as_slice).collect();
        let mut one = StrTab::new();
        let mut all = StrTab::new();
        for table in [&mut one, &mut all] {
            table.add(b"libc.so.6").unwrap();
            table.add(b"sym5").unwrap();
        }
        let expected: Vec<u32> = refs.iter().map(|t| one.add(t).unwrap()).collect();
        let start = all.data.len();
        let mut offsets = all.add_all(&refs).unwrap();
        assert_eq!(offsets, expected);
        assert_eq!(all.data, one.data);
        // Later single additions still find the batch's strings.
        assert_eq!(all.add(b"sym42").unwrap(), one.add(b"sym42").unwrap());
        assert_eq!(all.add(b"new").unwrap(), one.add(b"new").unwrap());
        assert_eq!(all.data, one.data);
        let merged = all.tail_merge().unwrap();
        merged.remap_names(&mut offsets, start);
        for (&got, &old) in offsets.iter().zip(&expected) {
            assert_eq!(got, merged.offset(old));
        }
    }

    #[test]
    fn repeated_batches_share_names_in_serial_and_parallel() {
        let words: Vec<_> = (0..12_000).map(|i| format!("word-{i}")).collect();
        let refs: Vec<_> = words.iter().map(String::as_bytes).collect();
        let mut expected = StrTab::new();
        let first: Vec<_> = refs[..8000]
            .iter()
            .map(|s| expected.add(s).unwrap())
            .collect();
        let second: Vec<_> = refs[4000..]
            .iter()
            .map(|s| expected.add(s).unwrap())
            .collect();
        for threads in [1, 4] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            pool.install(|| {
                let mut actual = StrTab::new();
                assert_eq!(actual.add_all(&refs[..8000]).unwrap(), first);
                assert_eq!(actual.add_all(&refs[4000..]).unwrap(), second);
                assert_eq!(actual.data, expected.data);
                for name in &refs {
                    assert_eq!(actual.lookup(name), expected.lookup(name));
                }
            });
        }
    }

    #[test]
    fn tail_merge_orders_colliding_suffixes_by_the_remaining_bytes() {
        let mut table = StrTab::new();
        let names: &[&[u8]] = &[
            b"\x81abcdefgh",
            b"abcdefgh",
            b"\x80abcdefgh",
            b"\xff\x81abcdefgh",
            b"bcdefgh",
            b"gh",
            b"h",
            b"\x01\x81abcdefgh",
        ];
        let offsets = table.add_all(names).unwrap();
        let merged = table.tail_merge().unwrap();
        // Equal cached suffixes are resolved in full reversed-byte order.
        // Each tail uses the first surviving name after it in that order.
        assert_eq!(
            merged.data,
            b"\0\x80abcdefgh\0\xff\x81abcdefgh\0\x01\x81abcdefgh\0"
        );
        let end = |i: usize| merged.offset(offsets[i]) as usize + names[i].len();
        assert_eq!(end(0), end(7));
        for i in [1, 4, 5, 6] {
            assert_eq!(end(i), end(2));
        }
    }

    #[test]
    fn tail_merge_shares_suffixes() {
        let mut table = StrTab::new();
        let texts: [&[u8]; 9] = [
            b"puts",
            b"libc.so.6",
            b"fputs",
            b"s",
            b"so.6",
            b"xputs",
            b"uts",
            b"GLIBC_2.2.5",
            b"6",
        ];
        let old: Vec<u32> = texts.iter().map(|t| table.add(t).unwrap()).collect();
        let merged = table.tail_merge().unwrap();
        // The strings that are no tail of another stay, in order.
        assert_eq!(merged.data, b"\0libc.so.6\0fputs\0xputs\0GLIBC_2.2.5\0");
        for (text, &old) in texts.iter().zip(&old) {
            let at = merged.offset(old) as usize;
            assert_eq!(StrTab::string_at(&merged.data, merged.offset(old)), *text);
            assert!(at > 0 && at < merged.data.len());
        }
        assert_eq!(merged.offset(0), 0);
        // "puts" and "uts" are tails of both "fputs" and "xputs": which one
        // holds them is fixed by the contents alone.
        assert_eq!(merged.offset(old[0]) + 1, merged.offset(old[6]));
        let empty = StrTab::new().tail_merge().unwrap();
        assert_eq!(empty.data, [0]);
    }
}
