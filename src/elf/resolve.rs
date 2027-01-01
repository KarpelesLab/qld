//! ELF symbol precedence, COMDAT deduplication, and resolution diagnostics.
//!
//! # Precedence
//!
//! [`ElfRules`] ranks definitions as GNU ld, gold, lld and mold do:
//! strong > common (the larger wins) > weak > shared and lazy, with ties
//! going to the earlier input. Two strong definitions are a duplicate-symbol
//! error, unless both come from COMDAT group sections (C++ inline functions,
//! static locals and template instances are emitted once per object; only
//! one group survives), are equal absolute values, or qualify for the
//! `--just-symbols` exemption in [`report_duplicates`].
//!
//! Between a shared library and an unextracted archive member, the earlier
//! one on the command line wins, as in GNU ld: a member of an archive that
//! comes first is extracted by a non-weak reference, and the shared library
//! is used otherwise. This is what keeps gcc's `-lgcc --as-needed -lgcc_s`
//! from binding `__popcountdi2` to `libgcc_s.so.1` (and adding a
//! `DT_NEEDED` on it) where GNU ld links the helper from `libgcc.a`. A
//! symbol that ends resolution with an unextracted lazy definition (only
//! weak references, or none) is bound to its shared definition afterwards
//! by [`dso::bind_unextracted`](super::dso::bind_unextracted).
//!
//! # COMDAT groups
//!
//! Groups are claimed while resolution loads files ([`ComdatHook`], a
//! [`RoundHook`]): for each signature, the copy in the file loaded in the
//! earliest round wins, and among the files of one round the one with the
//! lowest input position. A file that loses a claim reports the definitions
//! in that group's sections as [`SymbolUse::Ignore`](crate::symbols::SymbolUse::Ignore), so they never compete
//! and its references bind to the kept copy. [`deduplicate_comdat`] then
//! marks the members of the discarded copies dead.
//!
//! Symbols of IR files claimed by an LTO plugin carry COMDAT keys, which
//! name the same groups as section group signatures do; they are claimed
//! alongside regular objects' groups, so the copy kept can be native or IR
//! whichever file comes first ([`lto`](super::lto)).
//!
//! GNU ld keeps the first copy it loads. It loads archive members as it
//! meets them on the command line (rescanning `--start-group` groups), so a
//! member extracted by a reference from a later file is loaded after that
//! file; qld's rounds extract members after every file of the previous
//! round, so a group in such a member can lose to a copy in a later object
//! where GNU ld keeps the member's. The copies are interchangeable by the
//! one-definition rule.

#![deny(clippy::arithmetic_side_effects)]

use core::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use rayon::prelude::*;

use crate::args::TextOutput;
use crate::diag::{Diagnostic, DiagnosticSink};
use crate::elf::read::SectionIndex;
use crate::error::{Error, Result};
use crate::ids::FileId;
use crate::symbols::{
    ClaimRound, Definition, DefinitionKind, GroupClaims, GroupSlots, InputPosition, LoadHook,
    Resolution, ResolveFile, Resolver, RoundFile, RoundHook, SymbolName, SymbolUse,
};

use super::inputs::{ElfInput, InputRole, LtoMode};
use super::object::ObjectInput;
use super::sections::Sections;

/// Bit of [`Definition::aux`] set for definitions in COMDAT group sections.
pub const AUX_COMDAT: u64 = 1 << 63;

/// The ELF precedence rules; see the [module documentation](self).
#[derive(Clone, Copy, Debug, Default)]
pub struct ElfRules {
    /// `--allow-multiple-definition`: duplicate strong definitions are not
    /// errors (the first one wins).
    pub allow_multiple_definition: bool,
    /// `--fortran-common`: an archive member that defines a symbol is
    /// extracted to replace a common definition of it.
    pub fortran_common: bool,
}

impl ElfRules {
    /// Rank of a definition kind; higher wins.
    #[must_use]
    pub const fn rank(kind: DefinitionKind) -> u8 {
        match kind {
            DefinitionKind::Undefined => 0,
            DefinitionKind::Lazy => 1,
            DefinitionKind::Shared => 2,
            DefinitionKind::Weak => 3,
            DefinitionKind::Common => 4,
            DefinitionKind::Regular => 5,
        }
    }
}

impl Resolver for ElfRules {
    fn compare(&self, a: &Definition, b: &Definition) -> Ordering {
        // A lazy member and a shared library: the earlier input wins.
        if matches!(
            (a.kind, b.kind),
            (DefinitionKind::Lazy, DefinitionKind::Shared)
                | (DefinitionKind::Shared, DefinitionKind::Lazy)
        ) {
            return b.position.cmp(&a.position);
        }
        let by_rank = Self::rank(a.kind).cmp(&Self::rank(b.kind));
        if by_rank == Ordering::Equal && a.kind == DefinitionKind::Common {
            return (a.aux & !AUX_COMDAT).cmp(&(b.aux & !AUX_COMDAT));
        }
        by_rank
    }

    fn is_duplicate(&self, winner: &Definition, other: &Definition) -> bool {
        !self.allow_multiple_definition
            && winner.kind == DefinitionKind::Regular
            && other.kind == DefinitionKind::Regular
            && (winner.aux & AUX_COMDAT == 0 || other.aux & AUX_COMDAT == 0)
    }

    fn common_extracts(&self) -> bool {
        self.fortran_common
    }
}

/// Claims COMDAT groups as resolution rounds load files; see the [module
/// documentation](self).
///
/// Regular objects look their groups up in a [`GroupSlots`] table as they
/// load (maybe before their round, when resolution loads them early), and
/// offer them in the round that makes them live, one atomic operation per
/// group. Inside LTO's claim hook, which does not forward the load hook,
/// every file offers its groups by key in `after_load` instead, into a
/// [`GroupClaims`] table, where the COMDAT keys of IR files and the group
/// signatures of regular objects compete. A resolution uses one table or
/// the other, never both.
#[derive(Debug, Default)]
pub struct ComdatHook<'a> {
    claims: GroupClaims<'a>,
    slots: GroupSlots<'a>,
    /// [`RoundHook::timing`]: the link's
    /// [`LinkOptions::timing`](crate::args::LinkOptions::timing).
    timing: Option<TextOutput>,
}

/// A group of [`ObjectInput::group_slots`] that makes no offer.
const NO_SLOT: u32 = u32::MAX;

/// The offers a file made for its groups in a round, as
/// [`ComdatHook::after_load`] settles them.
enum Offers {
    /// No groups (neither an object nor an IR file).
    None,
    /// By slot, as the object loaded ([`ObjectInput::group_slots`]).
    OnLoad,
    /// By slot, in `after_load`, with the file's rank (`NO_SLOT` for groups
    /// that made no offer).
    Slots(Vec<u32>, u32),
    /// By key: whether each offer held its key when it was made.
    Keys(Vec<bool>),
}

/// The slots of an object's groups (`NO_SLOT` for groups discarded before).
fn group_slots<'a, F: crate::elf::read::ElfFormat>(
    slots: &GroupSlots<'a>,
    object: &ObjectInput<'a, F>,
) -> Result<Vec<u32>> {
    (0..object.groups.len())
        .map(|index| {
            if discarded_before(object, index) {
                return Ok(NO_SLOT);
            }
            slots
                .slot(object.groups[index].key)
                .filter(|&slot| slot != NO_SLOT)
                .ok_or_else(too_many_groups)
        })
        .collect()
}

fn too_many_groups() -> Error {
    Error::Limit("more than 2^32 - 1 COMDAT groups".into())
}

impl<'a> ComdatHook<'a> {
    /// A hook that reports resolution's step times to `timing` (the link's
    /// [`LinkOptions::timing`](crate::args::LinkOptions::timing)).
    #[must_use]
    pub fn new(timing: Option<TextOutput>) -> Self {
        Self {
            timing,
            ..Self::default()
        }
    }

    /// Offers the groups of a regular object by key; returns whether each
    /// offer held the key when it was made. An offer that did not has lost
    /// for good (the claim can only go lower); one that did must look again
    /// once every offer of the round is in.
    fn offer_groups<F: crate::elf::read::ElfFormat>(
        round: &ClaimRound<'_, 'a>,
        object: &ObjectInput<'a, F>,
        file: FileId,
        position: InputPosition,
    ) -> Vec<bool> {
        object
            .groups
            .iter()
            .enumerate()
            .map(|(index, group)| {
                !discarded_before(object, index) && round.offer(group.key, position, file)
            })
            .collect()
    }
}

/// Whether an earlier resolution (the one before LTO) discarded group
/// `index`: it stays discarded, as the kept copy may now be in code LTO
/// generated without a group.
fn discarded_before<F: crate::elf::read::ElfFormat>(
    object: &ObjectInput<'_, F>,
    index: usize,
) -> bool {
    object.discarded_groups.get(index).copied().unwrap_or(false)
}

/// The claim round of resolution round `round`.
fn claim_round(round: usize) -> u32 {
    u32::try_from(round).unwrap_or(u32::MAX).saturating_add(1)
}

impl<'a, F: crate::elf::read::ElfFormat> LoadHook<ElfInput<'a, F>> for ComdatHook<'a> {
    /// Only LTO's claim hook changes names, of the IR files it claims.
    fn keeps_names(&self, file: &ElfInput<'a, F>) -> bool {
        file.lto_mode() != LtoMode::Claim || file.pending_ir().is_none()
    }

    fn prepare(&self, _: FileId, file: &mut ElfInput<'a, F>) -> Result<()> {
        // A file LTO may claim offers in `after_load`, once it is known
        // whether its groups are native or IR.
        if file.ir.is_none() && self.keeps_names(file) {
            let slots = &self.slots;
            if let Some(object) = &mut file.object {
                object.group_slots = Some(group_slots(slots, object)?);
            }
        }
        Ok(())
    }

    fn on_load(
        &self,
        round: usize,
        _: FileId,
        rank: u32,
        file: &mut ElfInput<'a, F>,
    ) -> Result<()> {
        if let Some(object) = &mut file.object
            && let Some(slots) = &object.group_slots
        {
            let round = claim_round(round);
            for &slot in slots {
                if slot != NO_SLOT {
                    self.slots.offer(slot, round, rank);
                }
            }
            object.claim_rank = Some(rank);
        }
        Ok(())
    }
}

impl<'a, F: crate::elf::read::ElfFormat> RoundHook<ElfInput<'a, F>> for ComdatHook<'a> {
    fn load_hook(&self) -> Option<&dyn LoadHook<ElfInput<'a, F>>> {
        Some(self)
    }

    fn timing(&self) -> Option<&TextOutput> {
        self.timing.as_ref()
    }

    fn after_load(
        &mut self,
        round: usize,
        files: &mut [RoundFile<'_, ElfInput<'a, F>>],
    ) -> Result<()> {
        let claim_round = claim_round(round);
        let by_key = self.claims.in_round(claim_round);
        let slots = &self.slots;
        // The offers made now: those of IR files (claimed by LTO's hook in
        // this round), and those of objects that offered no slots as they
        // loaded (when the driver uses no load hook). By slot when the
        // driver gives ranks (it then uses the load hook, so every object
        // offered by slot), by key otherwise.
        let held: Vec<Result<Offers>> = files
            .par_iter()
            .map(|round_file| {
                let file = &round_file.file;
                // An IR file's COMDAT keys compete with the group signatures
                // of regular objects: they name the same groups.
                if let Some(ir) = &file.ir {
                    return Ok(match round_file.rank {
                        Some(rank) => {
                            let group_slots = ir
                                .comdats
                                .iter()
                                .map(|&key| {
                                    let slot = slots
                                        .slot(SymbolName::new(key))
                                        .filter(|&slot| slot != NO_SLOT)
                                        .ok_or_else(too_many_groups)?;
                                    slots.offer(slot, claim_round, rank);
                                    Ok(slot)
                                })
                                .collect::<Result<Vec<u32>>>()?;
                            Offers::Slots(group_slots, rank)
                        }
                        None => Offers::Keys(
                            ir.comdats
                                .iter()
                                .map(|&key| {
                                    by_key.offer(SymbolName::new(key), file.position, round_file.id)
                                })
                                .collect(),
                        ),
                    });
                }
                let Some(object) = &file.object else {
                    return Ok(Offers::None);
                };
                if object.group_slots.is_some() && object.claim_rank.is_some() {
                    return Ok(Offers::OnLoad);
                }
                if let Some(rank) = round_file.rank {
                    // An object that LTO could have claimed but did not.
                    let group_slots = group_slots(slots, object)?;
                    for &slot in &group_slots {
                        if slot != NO_SLOT {
                            slots.offer(slot, claim_round, rank);
                        }
                    }
                    return Ok(Offers::Slots(group_slots, rank));
                }
                Ok(Offers::Keys(Self::offer_groups(
                    &by_key,
                    object,
                    round_file.id,
                    file.position,
                )))
            })
            .collect();
        let held = held.into_iter().collect::<Result<Vec<Offers>>>()?;
        files
            .par_iter_mut()
            .zip(held)
            .for_each(|(round_file, held)| {
                let id = round_file.id;
                // Whether the group at `index` (with `key`) is kept.
                let kept = |index: usize, key: &SymbolName<'_>| match &held {
                    Offers::Keys(held) => {
                        held.get(index).copied().unwrap_or(false) && by_key.owner(key) == Some(id)
                    }
                    Offers::Slots(group_slots, rank) => {
                        group_slots.get(index).is_some_and(|&slot| {
                            slot != NO_SLOT && slots.holds(slot, claim_round, *rank)
                        })
                    }
                    Offers::OnLoad | Offers::None => false,
                };
                if let Some(ir) = &mut round_file.file.ir {
                    let discarded: Vec<bool> = ir
                        .comdats
                        .iter()
                        .enumerate()
                        .map(|(index, &key)| !kept(index, &SymbolName::new(key)))
                        .collect();
                    if discarded.contains(&true) {
                        ir.discard_comdats(discarded);
                    }
                    return;
                }
                let Some(object) = &mut round_file.file.object else {
                    return;
                };
                let discarded: Vec<bool> =
                    match (&held, object.group_slots.take(), object.claim_rank.take()) {
                        (Offers::OnLoad, Some(group_slots), Some(rank)) => group_slots
                            .iter()
                            .map(|&slot| slot == NO_SLOT || !slots.holds(slot, claim_round, rank))
                            .collect(),
                        _ => object
                            .groups
                            .iter()
                            .enumerate()
                            .map(|(index, group)| !kept(index, &group.key))
                            .collect(),
                    };
                if discarded.contains(&true) {
                    object.discard_groups(discarded);
                }
            });
        Ok(())
    }
}

/// Marks dead the members of the COMDAT group copies [`ComdatHook`]
/// discarded. Returns the number of discarded groups.
pub fn deduplicate_comdat<F: crate::elf::read::ElfFormat>(
    files: &[ElfInput<'_, F>],
    sections: &mut Sections,
) -> usize {
    let mut discarded = 0usize;
    for (file_index, file) in files.iter().enumerate() {
        let Some(object) = &file.object else {
            continue;
        };
        if sections
            .base
            .get(file_index)
            .is_none_or(|&b| b == super::sections::NONE)
        {
            continue;
        }
        for (group, &dropped) in object.groups.iter().zip(&object.discarded_groups) {
            if !dropped {
                continue;
            }
            discarded = discarded.saturating_add(1);
            for &member in &group.members {
                if let Some(id) = sections.id(file_index, member)
                    && let Some(live) = sections.live.get_mut(id.index())
                {
                    *live = false;
                }
            }
        }
    }
    discarded
}

/// GNU ld accepts equal absolute definitions. A section definition
/// converted to absolute by `-R` follows a separate rule, even at the
/// same address. Check origins only for the resolver's duplicate list.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    Discarded,
    ImportedSection,
    Absolute(u64),
    Other,
}

impl Origin {
    fn conflicts(self, other: Self, strict: bool) -> bool {
        match (self, other) {
            (Self::Discarded, _) | (_, Self::Discarded) => false,
            (Self::ImportedSection, _) | (_, Self::ImportedSection) => strict,
            (Self::Absolute(a), Self::Absolute(b)) => a != b,
            _ => true,
        }
    }
}

fn origin<F: crate::elf::read::ElfFormat>(
    files: &[ElfInput<'_, F>],
    sections: &Sections,
    def: &Definition,
) -> Origin {
    let index = def.index as usize;
    let file_index = def.file.index();
    let Some(input) = files.get(file_index) else {
        return Origin::Other;
    };
    if input
        .imported_sections
        .as_ref()
        .and_then(|flags| flags.get(index))
        == Some(&true)
    {
        return Origin::ImportedSection;
    }
    let Some(object) = &input.object else {
        return Origin::Other;
    };
    let Some(symbol_index) = index.checked_add(object.first_global) else {
        return Origin::Other;
    };
    let Some(raw) = object.elf.symbols().get_raw(symbol_index) else {
        return Origin::Other;
    };
    match object.elf.symbols().section(symbol_index, &raw) {
        Ok(SectionIndex::Section(section)) if !sections.is_live_in(file_index, section) => {
            Origin::Discarded
        }
        Ok(SectionIndex::Absolute) => Origin::Absolute(raw.st_value),
        _ => Origin::Other,
    }
}

/// Reports duplicate definitions, lld-style. Returns the number of errors.
pub fn report_duplicates<F: crate::elf::read::ElfFormat>(
    files: &[ElfInput<'_, F>],
    resolution: &Resolution<'_>,
    sections: &Sections,
    options: &crate::args::LinkOptions,
    diagnostics: &dyn DiagnosticSink,
) -> usize {
    let demangle = options.demangle;
    let mut errors = 0usize;
    let mut extractions = Extractions::new(files, resolution, demangle);
    for duplicate in resolution.duplicates() {
        let winner = origin(files, sections, &duplicate.winner);
        let others: Vec<&Definition> = duplicate
            .others
            .iter()
            .filter(|def| {
                winner.conflicts(
                    origin(files, sections, def),
                    options.disable_multiple_abs_defs,
                )
            })
            .collect();
        if others.is_empty() {
            continue;
        }
        let mut diagnostic = Diagnostic::error(format!(
            "duplicate symbol: {}",
            crate::hints::display_symbol(duplicate.name.bytes(), demangle)
        ))
        .order(duplicate.winner.position.raw());
        for def in std::iter::once(&duplicate.winner).chain(others.iter().copied()) {
            diagnostic = diagnostic.detail(format!("defined at {}", definition_site(files, def)));
        }
        let defined_in = std::iter::once(&duplicate.winner)
            .chain(others)
            .map(|def| def.file);
        for note in extractions.explain(defined_in) {
            diagnostic = diagnostic.note(note);
        }
        diagnostics.emit(diagnostic);
        errors = errors.saturating_add(1);
    }
    errors
}

/// Explains why archive members are in the link, for definitions that
/// conflict only because a member was extracted: which symbol extracted it,
/// and which input refers to that symbol.
struct Extractions<'r, 'a, F: crate::elf::read::ElfFormat> {
    files: &'r [ElfInput<'a, F>],
    resolution: &'r Resolution<'a>,
    demangle: bool,
    /// Members already looked up: the note, and the file whose reference
    /// extracted the member.
    known: HashMap<FileId, Option<(String, Option<FileId>)>>,
}

impl<'r, 'a, F: crate::elf::read::ElfFormat> Extractions<'r, 'a, F> {
    /// The most notes one diagnostic gets.
    const NOTES: usize = 5;
    /// The most members looked up in one link: each lookup searches every
    /// input's symbols, and past the error limit nobody reads the answer.
    const LOOKUPS: usize = 64;

    fn new(files: &'r [ElfInput<'a, F>], resolution: &'r Resolution<'a>, demangle: bool) -> Self {
        Self {
            files,
            resolution,
            demangle,
            known: HashMap::new(),
        }
    }

    /// One note for each member among `defined_in`, followed by those of
    /// the members whose references extracted it.
    fn explain(&mut self, defined_in: impl Iterator<Item = FileId>) -> Vec<String> {
        let mut notes = Vec::new();
        let mut seen = HashSet::new();
        for file in defined_in {
            let mut next = Some(file);
            // A chain ends: each reference is from an earlier round.
            while let Some(member) = next
                && notes.len() < Self::NOTES
                && seen.insert(member)
            {
                next = None;
                if !self.known.contains_key(&member) {
                    if self.known.len() >= Self::LOOKUPS {
                        break;
                    }
                    let found = self.lookup(member);
                    self.known.insert(member, found);
                }
                if let Some(Some((note, from))) = self.known.get(&member) {
                    notes.push(note.clone());
                    next = *from;
                }
            }
        }
        notes
    }

    fn lookup(&self, member: FileId) -> Option<(String, Option<FileId>)> {
        let (round, id) = self.resolution.extracted_for(member)?;
        let uses = |file: FileId, input: &ElfInput<'a, F>, wanted: fn(SymbolUse) -> bool| {
            self.resolution
                .symbol_ids(file)
                .iter()
                .enumerate()
                .filter(|&(_, &used)| used == id)
                .map(|(index, _)| index)
                .find(|&index| wanted(input.symbol_use(index)))
        };
        let live_before = |file: FileId| {
            self.resolution
                .extracted_for(file)
                .is_none_or(|(extracted, _)| extracted < round)
        };
        // The first input with such a symbol that was live by then.
        let first = |wanted: fn(SymbolUse) -> bool| {
            self.resolution
                .live_files()
                .filter_map(|file| {
                    let input = self.files.get(file.index())?;
                    let index = uses(file, input, wanted)?;
                    live_before(file).then_some((input.position, file, input, index))
                })
                .min_by_key(|&(position, file, _, _)| (position, file))
        };
        let reference = first(|used| matches!(used, SymbolUse::Reference { weak: false }));
        // A common symbol extracts a member that defines it for real.
        let (found, relation) = match reference {
            Some(found) => (found, "referenced by"),
            None => (
                first(|used| {
                    matches!(
                        used,
                        SymbolUse::Definition {
                            kind: DefinitionKind::Common,
                            ..
                        }
                    )
                })?,
                "a common symbol in",
            ),
        };
        let (_, from, input, index) = found;
        let name = input.symbol_names().get(index)?;
        let name = crate::hints::display_symbol(name.bytes(), self.demangle);
        let member = self.files.get(member.index())?.display();
        if input.role == InputRole::Internal {
            // `-u`, the entry point, or a linker script.
            let note = format!("{member} was extracted for {name}, which the link itself needs");
            return Some((note, None));
        }
        let note = format!(
            "{member} was extracted for {name}, {relation} {}",
            input.display()
        );
        Some((note, Some(from)))
    }
}

/// `file.o:(.section+0xoffset)` for a definition.
#[must_use]
pub fn definition_site<F: crate::elf::read::ElfFormat>(
    files: &[ElfInput<'_, F>],
    def: &Definition,
) -> String {
    let Some(file) = files.get(def.file.index()) else {
        return "<linker>".to_string();
    };
    let Some(object) = &file.object else {
        return file.display();
    };
    let index = (def.index as usize).saturating_add(object.first_global);
    let Ok(symbol) = object.elf.symbols().get(index) else {
        return file.display();
    };
    match symbol.section {
        SectionIndex::Section(section) => {
            let name = object.section(section).map_or_else(String::new, |s| {
                String::from_utf8_lossy(s.name).into_owned()
            });
            format!("{}:({name}+{:#x})", file.display(), symbol.value)
        }
        _ => file.display(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::FileId;
    use crate::symbols::InputPosition;
    use crate::symbols::takes_precedence;

    fn def(kind: DefinitionKind, position: u32, aux: u64) -> Definition {
        Definition {
            kind,
            file: FileId::new(position as usize),
            index: 0,
            position: InputPosition::new(position, 0),
            aux,
        }
    }

    #[test]
    fn precedence_and_duplicates() {
        let rules = ElfRules::default();
        let strong = def(DefinitionKind::Regular, 2, 0);
        let weak = def(DefinitionKind::Weak, 1, 0);
        let common_small = def(DefinitionKind::Common, 0, 4);
        let common_large = def(DefinitionKind::Common, 3, 64);
        assert!(takes_precedence(&rules, &strong, &weak));
        assert!(takes_precedence(&rules, &common_small, &weak));
        assert!(takes_precedence(&rules, &common_large, &common_small));
        assert!(takes_precedence(&rules, &strong, &common_large));

        // Shared versus lazy: the earlier input, either way round.
        let lazy_early = def(DefinitionKind::Lazy, 1, 0);
        let shared = def(DefinitionKind::Shared, 2, 0);
        let lazy_late = def(DefinitionKind::Lazy, 3, 0);
        assert!(takes_precedence(&rules, &lazy_early, &shared));
        assert!(!takes_precedence(&rules, &shared, &lazy_early));
        assert!(takes_precedence(&rules, &shared, &lazy_late));
        assert!(!takes_precedence(&rules, &lazy_late, &shared));
        assert!(takes_precedence(&rules, &weak, &lazy_early));

        let comdat_a = def(DefinitionKind::Regular, 1, AUX_COMDAT);
        let comdat_b = def(DefinitionKind::Regular, 2, AUX_COMDAT);
        assert!(!rules.is_duplicate(&comdat_a, &comdat_b));
        assert!(rules.is_duplicate(&strong, &comdat_a));
        assert!(rules.is_duplicate(&strong, &def(DefinitionKind::Regular, 5, 0)));
        let permissive = ElfRules {
            allow_multiple_definition: true,
            ..ElfRules::default()
        };
        assert!(!permissive.is_duplicate(&strong, &def(DefinitionKind::Regular, 5, 0)));
    }
}
