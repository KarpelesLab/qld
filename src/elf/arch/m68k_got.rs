//! The m68k GOT: which entry goes where, and what `%a5` points at.
//!
//! **Workstream W55.** An m68k object reaches its GOT entries by the offset
//! from the GOT pointer it loaded, and `-fpic` code has only 16 bits for
//! it, hand-written code sometimes 8. Entry order therefore matters, and a
//! large link may need more than one GOT. GNU ld has three models,
//! `--got=` ([`GotType`]):
//!
//! - `single`, the default: one table, whose pointer is
//!   `_GLOBAL_OFFSET_TABLE_`, the start of `.got.plt`. Here `.got` lies on
//!   one side of it, before it, or after it with `-z now`, so the entries
//!   that short offsets name are put nearest to it.
//! - `negative`: one table whose pointer is in its middle, which doubles
//!   its reach.
//! - `multigot`: as many tables with such a pointer as it takes. Objects
//!   join the current table in link order until its short entries would no
//!   longer all be reachable; the next object starts another.
//!
//! In the last two the pointer is the *object's*:
//! `_GLOBAL_OFFSET_TABLE_@GOTPC` in the code of an object is the middle of
//! the table that object uses, while the symbol itself, and `DT_PLTGOT`,
//! stay at `.got.plt`. An entry that several tables hold exists several
//! times, each with its dynamic relocation.
//!
//! The model needs what no other architecture's GOT planning keeps: which
//! *file* uses which entry, and with how wide an offset ([`GotUse`]). The
//! scan records it for m68k links only.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use crate::args::GotType;
use crate::elf::synth::Owner;

use super::{Class, GotKind, Kind, Width};

/// How wide the offsets of an entry from the GOT pointer are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reach {
    /// 8 bits, signed.
    Byte,
    /// 16 bits, signed.
    Word,
    /// Anywhere.
    Long,
}

impl Reach {
    /// The reach relocations classified as `class` need of their entry.
    /// `R_68K_GOT32/16/8` address the entry from the code, not from the
    /// GOT pointer, so no place in the GOT brings it nearer.
    #[must_use]
    pub fn of(class: Class) -> Self {
        match (class.kind, class.width) {
            (Kind::GotSlotRel, Width::I8) => Self::Byte,
            (Kind::GotSlotRel, Width::I16) => Self::Word,
            _ => Self::Long,
        }
    }
}

/// An entry, by what it holds and for whom. The order is the order of
/// entries of the same reach in the table.
type Key = (GotKind, Owner);

/// One file's use of a GOT entry, with the shortest offset it uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GotUse {
    /// What the entry holds.
    pub kind: GotKind,
    /// The symbol.
    pub owner: Owner,
    /// The width of the offset.
    pub reach: Reach,
}

impl GotUse {
    /// A use of `owner`'s entry by a relocation of `class`. The
    /// module-local pair has no owner: every use of it is the same.
    #[must_use]
    pub fn new(class: Class, owner: Owner) -> Self {
        let owner = if class.slot == GotKind::TlsLd {
            Owner::Local { file: 0, symbol: 0 }
        } else {
            owner
        };
        Self {
            kind: class.slot,
            owner,
            reach: Reach::of(class),
        }
    }
}

/// Sorts `uses` and leaves each entry's shortest.
pub fn normalize(uses: &mut Vec<GotUse>) {
    uses.sort_unstable();
    uses.dedup_by_key(|u| (u.kind, u.owner));
}

/// The number of words of an entry.
fn words(kind: GotKind) -> u64 {
    match kind {
        GotKind::TlsGd | GotKind::TlsDesc | GotKind::TlsLd => 2,
        GotKind::Address | GotKind::TpOff | GotKind::DtpOff => 1,
    }
}

/// The most words of 8-bit reach, and of 8- and 16-bit reach together,
/// that one table with a centred pointer takes (GNU ld's
/// `ELF_M68K_R_8_MAX_N_SLOTS_IN_GOT` and `ELF_M68K_R_8_16_…`).
const MAX_BYTE_WORDS: u64 = 0x40 - 1;
const MAX_WORD_WORDS: u64 = 0x4000 - 2;

/// Entries while a table fills: the shortest reach of each, and the number
/// of words of each reach.
#[derive(Default)]
struct Filling {
    entries: BTreeMap<Key, Reach>,
    byte: u64,
    word: u64,
}

impl Filling {
    /// Adds one file's uses, unless they no longer fit; a table's first
    /// file always does (an offset that is then out of range is reported
    /// where it is applied).
    fn add(&mut self, uses: &[GotUse]) -> bool {
        let (mut byte, mut word) = (self.byte, self.word);
        for new in uses {
            let size = words(new.kind);
            let old = self.entries.get(&(new.kind, new.owner)).copied();
            if old.is_some_and(|old| old <= new.reach) {
                continue;
            }
            match old {
                Some(Reach::Word) => word = word.saturating_sub(size),
                Some(Reach::Byte | Reach::Long) | None => {}
            }
            match new.reach {
                Reach::Byte => byte = byte.saturating_add(size),
                Reach::Word => word = word.saturating_add(size),
                Reach::Long => {}
            }
        }
        if !self.entries.is_empty()
            && (byte > MAX_BYTE_WORDS || byte.saturating_add(word) > MAX_WORD_WORDS)
        {
            return false;
        }
        (self.byte, self.word) = (byte, word);
        for new in uses {
            self.entries
                .entry((new.kind, new.owner))
                .and_modify(|reach| *reach = new.reach.min(*reach))
                .or_insert(new.reach);
        }
        true
    }

    /// The entries by reach, then in table order.
    fn sorted(self) -> Vec<(Reach, Key)> {
        let mut list: Vec<_> = self.entries.into_iter().map(|(key, r)| (r, key)).collect();
        list.sort_unstable();
        list
    }
}

/// One table.
#[derive(Debug, Default)]
struct Table {
    /// The GOT word the pointer of its objects is at.
    pointer: u64,
    /// The GOT word of each entry, sorted by entry.
    entries: Vec<(Key, u64)>,
}

/// Where every GOT entry is.
#[derive(Debug, Default)]
pub struct Plan {
    /// The size of `.got`, in words.
    words: u64,
    tables: Vec<Table>,
    /// The table each file uses, if it uses one.
    table_of: Vec<Option<usize>>,
    /// Objects have pointers of their own ([`Plan::pointer`]).
    own_pointers: bool,
}

impl Plan {
    /// Plans the GOT for `files`, the [normalized](normalize) uses of each
    /// input file in link order. `bind_now` is whether `.got.plt`, where
    /// the pointer of a single table is, comes before the entries.
    #[must_use]
    pub fn new<'u>(
        files: impl Iterator<Item = &'u [GotUse]>,
        model: GotType,
        bind_now: bool,
    ) -> Self {
        let mut plan = Self {
            own_pointers: !matches!(model, GotType::Single),
            ..Self::default()
        };
        let mut filled: Vec<Filling> = Vec::new();
        for uses in files {
            if uses.is_empty() {
                plan.table_of.push(None);
                continue;
            }
            let fits = match filled.last_mut() {
                Some(table) if model == GotType::MultiGot => table.add(uses),
                Some(table) => {
                    // One table, however much there is.
                    table.add_all(uses);
                    true
                }
                None => false,
            };
            if !fits {
                let mut table = Filling::default();
                table.add(uses);
                filled.push(table);
            }
            plan.table_of.push(filled.len().checked_sub(1));
        }
        for table in filled {
            let sorted = table.sorted();
            let table = if plan.own_pointers {
                centred(&sorted, plan.words)
            } else {
                one_sided(&sorted, bind_now)
            };
            let size = sorted
                .iter()
                .fold(0u64, |n, &(_, (kind, _))| n.saturating_add(words(kind)));
            plan.words = plan.words.saturating_add(size);
            plan.tables.push(table);
        }
        plan
    }

    /// The size of `.got`, in words.
    #[must_use]
    pub fn words(&self) -> u64 {
        self.words
    }

    /// The number of tables.
    #[must_use]
    pub fn tables(&self) -> usize {
        self.tables.len()
    }

    /// The GOT word of `owner`'s entry of `kind` in the table `file` uses,
    /// or in the first table that has one when `file` is `None`.
    #[must_use]
    pub fn word(&self, file: Option<usize>, owner: Owner, kind: GotKind) -> Option<u64> {
        let owner = if kind == GotKind::TlsLd {
            Owner::Local { file: 0, symbol: 0 }
        } else {
            owner
        };
        let find = |table: &Table| {
            let at = table
                .entries
                .binary_search_by_key(&(kind, owner), |&(key, _)| key)
                .ok()?;
            table.entries.get(at).map(|&(_, word)| word)
        };
        match file {
            Some(file) => find(self.tables.get((*self.table_of.get(file)?)?)?),
            None => self.tables.iter().find_map(find),
        }
    }

    /// The GOT word `file`'s GOT pointer is at, when it is not
    /// `_GLOBAL_OFFSET_TABLE_`.
    #[must_use]
    pub fn pointer(&self, file: usize) -> Option<u64> {
        if !self.own_pointers {
            return None;
        }
        let table = (*self.table_of.get(file)?)?;
        self.tables.get(table).map(|t| t.pointer)
    }

    /// Every entry of every table: its GOT word, owner and kind.
    pub fn iter(&self) -> impl Iterator<Item = (u64, Owner, GotKind)> + '_ {
        self.tables
            .iter()
            .flat_map(|table| &table.entries)
            .map(|&((kind, owner), word)| (word, owner, kind))
    }
}

impl Filling {
    fn add_all(&mut self, uses: &[GotUse]) {
        for new in uses {
            self.entries
                .entry((new.kind, new.owner))
                .and_modify(|reach| *reach = new.reach.min(*reach))
                .or_insert(new.reach);
        }
    }
}

/// Places the only table's entries next to `.got.plt`: before it, those of
/// the shortest reach last, or with `after`, following it, those first.
fn one_sided(sorted: &[(Reach, Key)], after: bool) -> Table {
    let mut entries = Vec::with_capacity(sorted.len());
    let mut next = 0u64;
    let mut place = |&(_, key): &(Reach, Key)| {
        entries.push((key, next));
        next = next.saturating_add(words(key.0));
    };
    if after {
        sorted.iter().for_each(&mut place);
    } else {
        sorted
            .chunk_by(|a, b| a.0 == b.0)
            .rev()
            .flatten()
            .for_each(&mut place);
    }
    entries.sort_unstable();
    Table {
        pointer: 0,
        entries,
    }
}

/// Places a table's entries from GOT word `start` on around a pointer:
/// each entry, the shortest reach first, goes to the side that has fewer
/// words.
fn centred(sorted: &[(Reach, Key)], start: u64) -> Table {
    let (mut before, mut after) = (0u64, 0u64);
    // The distance of each entry's first word from the pointer.
    let sides: Vec<(Key, bool, u64)> = sorted
        .iter()
        .map(|&(_, key)| {
            let size = words(key.0);
            if before < after {
                before = before.saturating_add(size);
                (key, true, before)
            } else {
                let at = after;
                after = after.saturating_add(size);
                (key, false, at)
            }
        })
        .collect();
    let pointer = start.saturating_add(before);
    let mut entries: Vec<(Key, u64)> = sides
        .into_iter()
        .map(|(key, is_before, distance)| {
            let word = if is_before {
                pointer.saturating_sub(distance)
            } else {
                pointer.saturating_add(distance)
            };
            (key, word)
        })
        .collect();
    entries.sort_unstable();
    Table { pointer, entries }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::SymbolId;

    fn entry(kind: GotKind, symbol: usize, reach: Reach) -> GotUse {
        GotUse {
            kind,
            owner: Owner::Global(SymbolId::new(symbol)),
            reach,
        }
    }

    fn plan(files: &[Vec<GotUse>], model: GotType, bind_now: bool) -> Plan {
        let mut files = files.to_vec();
        files.iter_mut().for_each(normalize);
        Plan::new(files.iter().map(Vec::as_slice), model, bind_now)
    }

    /// Every word belongs to one entry.
    fn check_tight(plan: &Plan) {
        let mut taken = vec![false; usize::try_from(plan.words()).expect("small")];
        for (word, _, kind) in plan.iter() {
            for at in word..word.saturating_add(words(kind)) {
                let slot = &mut taken[usize::try_from(at).expect("small")];
                assert!(!*slot, "word {at} twice");
                *slot = true;
            }
        }
        assert!(taken.iter().all(|&t| t));
    }

    #[test]
    fn a_single_table_puts_short_offsets_next_to_the_pointer() {
        let file = vec![
            entry(GotKind::Address, 0, Reach::Long),
            entry(GotKind::Address, 1, Reach::Byte),
            entry(GotKind::TlsGd, 2, Reach::Word),
            // Used twice: the shorter counts.
            entry(GotKind::TpOff, 3, Reach::Long),
            entry(GotKind::TpOff, 3, Reach::Byte),
        ];
        let word =
            |plan: &Plan, kind, symbol| plan.word(None, Owner::Global(SymbolId::new(symbol)), kind);
        let before = plan(std::slice::from_ref(&file), GotType::Single, false);
        check_tight(&before);
        assert_eq!(before.words(), 5);
        assert_eq!(word(&before, GotKind::Address, 0), Some(0));
        assert_eq!(word(&before, GotKind::TlsGd, 2), Some(1));
        assert_eq!(word(&before, GotKind::Address, 1), Some(3));
        assert_eq!(word(&before, GotKind::TpOff, 3), Some(4));
        assert_eq!(before.pointer(0), None);
        let after = plan(&[file], GotType::Single, true);
        check_tight(&after);
        assert_eq!(word(&after, GotKind::Address, 1), Some(0));
        assert_eq!(word(&after, GotKind::Address, 0), Some(4));
        assert_eq!(word(&after, GotKind::TlsGd, 7), None);
    }

    #[test]
    fn a_centred_table_reaches_both_ways() {
        let file: Vec<GotUse> = (0..63)
            .map(|i| entry(GotKind::Address, i, Reach::Byte))
            .chain((100..200).map(|i| entry(GotKind::TlsGd, i, Reach::Word)))
            .collect();
        let plan = plan(&[vec![], file], GotType::Negative, false);
        check_tight(&plan);
        assert_eq!(plan.pointer(0), None);
        let pointer = plan.pointer(1).expect("a pointer");
        for (word, owner, kind) in plan.iter() {
            let distance = (word as i64 - pointer as i64) * 4;
            if kind == GotKind::Address {
                assert!((-128..128).contains(&distance), "{owner:?} at {distance}");
            }
        }
    }

    #[test]
    fn several_tables_when_one_is_not_enough() {
        let file = |from: usize| -> Vec<GotUse> {
            (from..from + 40)
                .map(|i| entry(GotKind::Address, i, Reach::Byte))
                .collect()
        };
        // The second file shares most of the first's entries; the third
        // does not fit with them, but repeats one.
        let files = [file(0), file(10), vec![], file(49)];
        let plan = plan(&files, GotType::MultiGot, false);
        check_tight(&plan);
        assert_eq!(plan.tables(), 2);
        assert_eq!(plan.words(), 50 + 40);
        assert_eq!(plan.pointer(0), plan.pointer(1));
        assert_ne!(plan.pointer(0), plan.pointer(3));
        let shared = Owner::Global(SymbolId::new(49));
        let word = |file| plan.word(Some(file), shared, GotKind::Address);
        assert_ne!(word(1), word(3));
        assert_eq!(word(2), None);
        for file in [0, 1, 3] {
            let pointer = plan.pointer(file).expect("a pointer") as i64;
            for u in &files[file] {
                let word = plan.word(Some(file), u.owner, u.kind).expect("an entry") as i64;
                assert!((-32..32).contains(&(word - pointer)));
            }
        }
    }

    #[test]
    fn an_entry_that_gets_a_shorter_offset_moves_between_the_counts() {
        let mut table = Filling::default();
        assert!(table.add(&[entry(GotKind::TlsGd, 1, Reach::Word)]));
        assert_eq!((table.byte, table.word), (0, 2));
        assert!(table.add(&[entry(GotKind::TlsGd, 1, Reach::Byte)]));
        assert_eq!((table.byte, table.word), (2, 0));
        assert!(table.add(&[entry(GotKind::TlsGd, 1, Reach::Long)]));
        assert_eq!((table.byte, table.word), (2, 0));
    }
}
