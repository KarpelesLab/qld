//! Identical code folding for PE images (`--icf=safe`, `--icf=all`): what
//! [`crate::passes::fold_identical`] works on, and what follows from it.
//!
//! | Section | May fold |
//! | --- | --- |
//! | `.text*`, `.gnu.linkonce.t.*` | with `all`; with `safe`, if its address is not significant |
//! | `.pdata*`, `.xdata*`, `.gcc_except_table*` | always: only the unwinder looks at them |
//! | `.rdata*`, `.rodata*` in a COMDAT group | if an `.llvm_addrsig` table says that its address is not significant, or if it is a vtable, as for lld |
//!
//! lld only folds COMDAT sections; GCC does not make one of each function
//! of `-ffunction-sections`, so qld looks at the others as well.
//!
//! **Unwind data.** Two functions fold only if they unwind alike. A section
//! of code therefore counts as referring to the `.pdata` sections that
//! describe it, and to its associative COMDAT sections; these fold when it
//! does, as they refer back to it. The call frame information of i386 is
//! one `.eh_frame` for a whole object, so the entries for a section count
//! as part of its contents, and those for a folded section are neutralized,
//! as `--gc-sections` does ([`super::gc`]).
//!
//! **Address significance.** An object with an `.llvm_addrsig` table lists
//! the symbols whose address it takes. In any other (GCC's), whatever
//! refers to a section takes its address, except for a branch and unwind or
//! debugging information. x86-64 has one relocation type for both; the byte
//! before the field tells them apart, since before a `disp32` it is a ModRM
//! byte, which no branch opcode ends in.
//!
//! A folded section is [`InputSection::folded`]: it leaves the layout, and
//! [`redirect`] gives it the address of the one that stays, so that its
//! symbols and what refers to them end up there.

#![deny(clippy::arithmetic_side_effects)]

use std::borrow::Cow;

use hashbrown::HashMap;
use rayon::prelude::*;

use crate::diag::{Diagnostic, DiagnosticSink, Severity};
use crate::error::{Error, Result};
use crate::ids::{FileId, SectionId, SymbolId};
use crate::passes::{Csr, IcfInput, IcfMode, IcfReloc, IcfSection, IcfTarget, fold_identical};
use crate::symbols::{DefinitionKind, Resolution, SymbolName, SymbolTable};

use super::edata::Exports;
use super::gc::{self, Edit};
use super::inputs::CoffInput;
use super::layout::{self, Layout};
use super::machine::{Machine, Names};
use super::object::{GlobalKind, InputSection, ParsedObject, RecordTarget};
use super::read::consts::{
    IMAGE_COMDAT_SELECT_ASSOCIATIVE, IMAGE_SCN_ALIGN_MASK, IMAGE_SCN_LNK_COMDAT,
    IMAGE_SCN_LNK_NRELOC_OVFL, IMAGE_SCN_MEM_WRITE,
    amd64::IMAGE_REL_AMD64_REL32,
    arm64::{IMAGE_REL_ARM64_BRANCH14, IMAGE_REL_ARM64_BRANCH19, IMAGE_REL_ARM64_BRANCH26},
    i386::IMAGE_REL_I386_REL32,
};
use super::read::{ADDRSIG_SECTION, AddrsigIter};

/// An input section: the index of its file, and its 1-based number.
type Section = (usize, u32);

/// The relocation type that stands for a section's unwind data and its
/// associative sections, which COFF does not have.
const ATTACHED: u32 = u32::MAX;

/// What [`fold`] works on.
#[derive(Debug)]
pub struct Request<'r, 'a> {
    /// The global symbol table.
    pub symbols: &'r SymbolTable<'a>,
    /// The resolution result.
    pub resolution: &'r Resolution<'a>,
    /// What undefined symbols stand for.
    pub aliases: &'r HashMap<SymbolId, SymbolId>,
    /// The symbols auto-import binds to an import address table slot.
    pub auto_imported: &'r HashMap<SymbolId, SymbolId>,
    /// The exports: other modules may look at their addresses.
    pub exports: &'r Exports,
    /// The output section a linker script puts each input section it
    /// matches in, and whether that is in `KEEP`.
    pub places: &'r HashMap<(u32, u32), (u32, bool)>,
    /// How C names are written.
    pub names: Names,
    /// Which sections may fold.
    pub mode: IcfMode,
}

/// What an input section is to folding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Kind {
    Code,
    Unwind,
    Data,
}

/// Whether `name` is `base`, or `base$...` or `base....`.
fn is_part(name: &[u8], base: &[u8]) -> bool {
    name.strip_prefix(base)
        .is_some_and(|rest| matches!(rest.first(), None | Some(b'$' | b'.')))
}

/// Whether a section describes code to the unwinder or to a debugger: a
/// reference from there does not take an address.
fn is_description(name: &[u8]) -> bool {
    [&b".pdata"[..], b".xdata", b".eh_frame"]
        .iter()
        .any(|known| name.starts_with(known))
        || layout::is_debug_section(name)
}

impl Kind {
    fn of(section: &InputSection<'_>) -> Option<Self> {
        let name: &[u8] = &section.name;
        if !section.is_live()
            || section.is_bss()
            || section.size == 0
            || section.header.characteristics & IMAGE_SCN_MEM_WRITE != 0
        {
            return None;
        }
        if name.starts_with(b".pdata")
            || name.starts_with(b".xdata")
            || is_part(name, b".gcc_except_table")
        {
            Some(Self::Unwind)
        } else if is_part(name, b".text") || is_part(name, b".gnu.linkonce.t") {
            section.header.is_code().then_some(Self::Code)
        } else if (is_part(name, b".rdata") || is_part(name, b".rodata"))
            && section.comdat.is_some()
        {
            Some(Self::Data)
        } else {
            None
        }
    }
}

/// Whether the COMDAT group of a section is a vtable: of the Itanium C++
/// ABI, or of Microsoft's.
fn is_vtable(section: &InputSection<'_>, names: Names) -> bool {
    section.comdat.is_some_and(|comdat| {
        let name = comdat.key.bytes();
        names.undecorate(name).starts_with(b"_ZTV") || name.starts_with(b"??_7")
    })
}

/// Whether a relocation takes the address of what it refers to, rather than
/// going there.
fn takes_address(machine: u16, r_type: u16, data: &[u8], offset: u32) -> bool {
    match Machine::from_coff(machine) {
        Ok(Machine::Amd64) if r_type == IMAGE_REL_AMD64_REL32 => {
            // mod 0, r/m 5: relative to the instruction pointer.
            let before = (offset as usize).checked_sub(1).and_then(|at| data.get(at));
            before.is_none_or(|byte| byte & 0xc7 == 0x05)
        }
        Ok(Machine::I386) => r_type != IMAGE_REL_I386_REL32,
        Ok(Machine::Arm64) => !matches!(
            r_type,
            IMAGE_REL_ARM64_BRANCH26 | IMAGE_REL_ARM64_BRANCH19 | IMAGE_REL_ARM64_BRANCH14
        ),
        _ => true,
    }
}

/// The inputs' sections, numbered through.
struct Index<'r, 'a> {
    request: &'r Request<'r, 'a>,
    files: &'r [CoffInput<'a>],
    /// The number of the first section of each file.
    first: Vec<usize>,
    /// Where each section is.
    sections: Vec<Section>,
}

impl<'r, 'a> Index<'r, 'a> {
    fn new(request: &'r Request<'r, 'a>, files: &'r [CoffInput<'a>]) -> Self {
        let mut first = Vec::with_capacity(files.len());
        let mut sections = Vec::new();
        for (index, file) in files.iter().enumerate() {
            first.push(sections.len());
            if !request.resolution.is_live(FileId::new(index)) {
                continue;
            }
            if let Some(parsed) = file.object() {
                sections.extend(
                    parsed
                        .sections
                        .iter()
                        .map(|section| (index, section.number)),
                );
            }
        }
        Self {
            request,
            files,
            first,
            sections,
        }
    }

    fn id(&self, (file, number): Section) -> Option<usize> {
        let at = self
            .first
            .get(file)?
            .checked_add(number.checked_sub(1)? as usize)?;
        (self.sections.get(at) == Some(&(file, number))).then_some(at)
    }

    fn get(&self, id: usize) -> Option<(&'r ParsedObject<'a>, &'r InputSection<'a>)> {
        let &(file, number) = self.sections.get(id)?;
        let parsed = self.files.get(file)?.object()?;
        Some((parsed, parsed.section(number)?))
    }

    /// What a symbol record stands for.
    fn target(&self, file: usize, record: u32) -> IcfTarget {
        let nothing = IcfTarget::Value(u64::MAX);
        let Some(parsed) = self.files.get(file).and_then(CoffInput::object) else {
            return nothing;
        };
        match parsed.targets.get(record as usize) {
            Some(&RecordTarget::Local { section, value }) => self.within((file, section), value),
            Some(&RecordTarget::Absolute(value)) => IcfTarget::Value(u64::from(value)),
            Some(&RecordTarget::Global(slot)) => {
                let ids = self.request.resolution.symbol_ids(FileId::new(file));
                let Some(&own) = ids.get(slot as usize) else {
                    return nothing;
                };
                // The field is one the runtime fixes up.
                if self.request.auto_imported.contains_key(&own) {
                    return IcfTarget::Symbol(own);
                }
                self.place(own)
            }
            _ => nothing,
        }
    }

    fn within(&self, section: Section, value: u32) -> IcfTarget {
        match self.id(section) {
            Some(id) => IcfTarget::Section {
                section: SectionId::new(id),
                offset: u64::from(value),
            },
            None => IcfTarget::Value(u64::MAX),
        }
    }

    /// What a symbol stands for.
    fn place(&self, symbol: SymbolId) -> IcfTarget {
        let mut id = symbol;
        for _ in 0..16u32 {
            if let Some((section, value)) = self.definition(id) {
                return self.within(section, value);
            }
            match self.request.aliases.get(&id) {
                Some(&next) if next != id => id = next,
                _ => break,
            }
        }
        IcfTarget::Symbol(id)
    }

    fn definition(&self, id: SymbolId) -> Option<(Section, u32)> {
        let definition = self.request.symbols.definition(id);
        if definition.kind != DefinitionKind::Regular
            || !self.request.resolution.is_live(definition.file)
        {
            return None;
        }
        let file = definition.file.index();
        let globals = &self.files.get(file)?.object()?.globals;
        match globals.get(definition.index as usize)?.kind {
            GlobalKind::Defined { section, value } => Some(((file, section), value)),
            _ => None,
        }
    }

    fn target_section(&self, file: usize, record: u32) -> Option<usize> {
        match self.target(file, record) {
            IcfTarget::Section { section, .. } => Some(section.index()),
            _ => None,
        }
    }

    /// The sections whose address the program may look at.
    fn significant(&self) -> Vec<bool> {
        let taken: Vec<Vec<usize>> = self
            .files
            .par_iter()
            .enumerate()
            .map(|(index, file)| {
                let Some(parsed) = file
                    .object()
                    .filter(|_| self.request.resolution.is_live(FileId::new(index)))
                else {
                    return Vec::new();
                };
                let table = parsed.sections.iter().find(|s| &*s.name == ADDRSIG_SECTION);
                if let Some(table) = table {
                    return AddrsigIter::new(&table.data)
                        .map_while(core::result::Result::ok)
                        .filter_map(|record| self.target_section(index, record))
                        .collect();
                }
                let mut taken = Vec::new();
                for section in &parsed.sections {
                    if !section.is_live() || is_description(&section.name) {
                        continue;
                    }
                    for (offset, r_type, record) in gc::relocations(parsed, section) {
                        if takes_address(parsed.machine(), r_type, &section.data, offset) {
                            taken.extend(self.target_section(index, record));
                        }
                    }
                }
                taken
            })
            .collect();
        let exported = self.request.exports.entries.iter().filter_map(|export| {
            let name = SymbolName::new(export.symbol.as_ref()?);
            match self.place(self.request.symbols.lookup(&name)?) {
                IcfTarget::Section { section, .. } => Some(section.index()),
                _ => None,
            }
        });
        let mut significant = vec![false; self.sections.len()];
        for id in taken.into_iter().flatten().chain(exported) {
            if let Some(slot) = significant.get_mut(id) {
                *slot = true;
            }
        }
        significant
    }

    /// Whether an object has an address-significance table.
    fn has_table(parsed: &ParsedObject<'_>) -> bool {
        parsed.sections.iter().any(|s| &*s.name == ADDRSIG_SECTION)
    }
}

/// What belongs to a section of code besides its bytes.
#[derive(Debug, Default)]
struct Extra {
    /// The sections that describe it or go with it.
    attached: Vec<usize>,
    /// Call frame information that describes it, with the common entries.
    frames: Vec<u8>,
    /// The relocations of that: offset, type and target.
    relocs: Vec<(u32, u16, IcfTarget)>,
    /// Where the entries are, to neutralize them.
    entries: Vec<(Section, (u32, u32))>,
    /// Whether something describes it that cannot be compared.
    unknown: bool,
}

/// Finds what belongs to each section of code.
fn extras(index: &Index<'_, '_>) -> HashMap<usize, Extra> {
    let mut extras: HashMap<usize, Extra> = HashMap::default();
    for (id, &(file, number)) in index.sections.iter().enumerate() {
        let Some((parsed, section)) = index.get(id).filter(|(_, section)| section.is_live()) else {
            continue;
        };
        if let Some(comdat) = section.comdat
            && comdat.selection == IMAGE_COMDAT_SELECT_ASSOCIATIVE
            && !layout::is_debug_section(&section.name)
            && let Some(parent) = index.id((file, comdat.associative))
        {
            extras.entry(parent).or_default().attached.push(id);
        }
        if section.name.starts_with(b".pdata") {
            let mut described: Vec<usize> = gc::relocations(parsed, section)
                .filter_map(|(_, _, record)| index.target_section(file, record))
                .filter(|&target| {
                    index.get(target).is_some_and(|(_, target)| {
                        !target.name.starts_with(b".xdata") && !target.name.starts_with(b".pdata")
                    })
                })
                .collect();
            described.sort_unstable();
            described.dedup();
            for code in described {
                let attached = &mut extras.entry(code).or_default().attached;
                if attached.last() != Some(&id) {
                    attached.push(id);
                }
            }
        } else if section.name.starts_with(b".eh_frame") {
            let relocs: Vec<_> = gc::relocations(parsed, section).collect();
            let Some(frames) = gc::read_frames((file, number), &section.data, &relocs) else {
                for (_, _, record) in relocs {
                    if let Some(code) = index.target_section(file, record) {
                        extras.entry(code).or_default().unknown = true;
                    }
                }
                continue;
            };
            for (frame, code) in frames {
                let Some(code) = index.target_section(file, code) else {
                    continue;
                };
                let extra = extras.entry(code).or_default();
                extra.entries.push(((file, number), (frame.pc, frame.end)));
                for (from, to) in [(frame.pc, frame.end), frame.common] {
                    let base = u32::try_from(extra.frames.len()).unwrap_or(u32::MAX);
                    let bytes = section.data.get(from as usize..to as usize);
                    extra.frames.extend_from_slice(bytes.unwrap_or_default());
                    let within = relocs.iter().filter(|(at, _, _)| (from..to).contains(at));
                    extra.relocs.extend(within.map(|&(at, r_type, record)| {
                        let at = at.wrapping_sub(from).saturating_add(base);
                        (at, r_type, index.target(file, record))
                    }));
                }
            }
        }
    }
    extras
}

/// Folds identical sections, reporting each if `print`
/// (`--print-icf-sections`).
///
/// # Errors
///
/// Returns [`Error::Internal`] if the pass rejects its input.
pub fn fold<'a>(
    files: &mut [CoffInput<'a>],
    request: &Request<'_, 'a>,
    print: bool,
    diagnostics: &dyn DiagnosticSink,
) -> Result<()> {
    let (folds, edits, messages) = {
        let index = Index::new(request, files);
        find(&index, print)?
    };
    for message in messages {
        diagnostics.emit(message);
    }
    for ((file, number), kept) in folds {
        if let Some(section) = files.get_mut(file).and_then(|f| gc::section_mut(f, number)) {
            section.folded = Some(kept);
        }
    }
    gc::neutralize(files, &edits);
    Ok(())
}

type Found = (Vec<(Section, Section)>, Vec<Edit>, Vec<Diagnostic>);

fn find(index: &Index<'_, '_>, print: bool) -> Result<Found> {
    let request = index.request;
    let total = index.sections.len();
    let extras = extras(index);
    let significant = index.significant();
    let is_significant = |id: usize| significant.get(id).copied().unwrap_or(true);

    // What must be equal besides the contents, interned in section order.
    type Key = (Kind, u32, u32, u32, u32);
    let mut interned: HashMap<Key, u64> = HashMap::default();
    let mut keys = Vec::with_capacity(total);
    for (id, &(file, number)) in index.sections.iter().enumerate() {
        let key = index.get(id).and_then(|(parsed, section)| {
            let kind = Kind::of(section)?;
            let at = (u32::try_from(file).unwrap_or(u32::MAX), number);
            let (output, keep) = request
                .places
                .get(&at)
                .copied()
                .unwrap_or((u32::MAX, false));
            let extra = extras.get(&id);
            let foldable = match kind {
                Kind::Unwind => true,
                Kind::Code => !keep && !extra.is_some_and(|extra| extra.unknown),
                Kind::Data => {
                    !keep
                        && (is_vtable(section, request.names)
                            || (Index::has_table(parsed) && !is_significant(id)))
                }
            };
            // The flags about the section's place in the file.
            let own = IMAGE_SCN_ALIGN_MASK | IMAGE_SCN_LNK_COMDAT | IMAGE_SCN_LNK_NRELOC_OVFL;
            let flags = section.header.characteristics & !own;
            foldable.then_some((kind, flags, section.align, output, section.size))
        });
        keys.push(key.map(|key| {
            let next = u64::try_from(interned.len()).unwrap_or(u64::MAX);
            (key.0, *interned.entry(key).or_insert(next))
        }));
    }

    // A section's bytes, with its call frame information after them.
    let contents: Vec<Cow<'_, [u8]>> = index
        .sections
        .iter()
        .enumerate()
        .map(|(id, _)| {
            let (Some(Some(_)), Some((_, section))) = (keys.get(id), index.get(id)) else {
                return Cow::Borrowed(&[][..]);
            };
            match extras.get(&id) {
                Some(extra) if !extra.frames.is_empty() => {
                    Cow::Owned([&section.data[..], &extra.frames].concat())
                }
                _ => Cow::Borrowed(&section.data[..]),
            }
        })
        .collect();
    let sections: Vec<IcfSection<'_>> = keys
        .iter()
        .zip(&contents)
        .enumerate()
        .map(|(id, (key, contents))| IcfSection {
            contents,
            key: key.map_or(u64::MAX, |(_, key)| key),
            foldable: key.is_some(),
            address_significant: matches!(key, Some((Kind::Code, _))) && is_significant(id),
        })
        .collect();

    let rows: Vec<Vec<IcfReloc>> = (0..total)
        .into_par_iter()
        .map(|id| {
            let (Some(Some(_)), Some((parsed, section)), Some(&(file, _))) =
                (keys.get(id), index.get(id), index.sections.get(id))
            else {
                return Vec::new();
            };
            let reloc = |offset: usize, kind: u32, target: IcfTarget| IcfReloc {
                offset: u64::try_from(offset).unwrap_or(u64::MAX),
                kind,
                addend: 0,
                target,
            };
            let mut row: Vec<IcfReloc> = gc::relocations(parsed, section)
                .map(|(offset, r_type, record)| {
                    let target = index.target(file, record);
                    reloc(offset as usize, u32::from(r_type), target)
                })
                .collect();
            if let Some(extra) = extras.get(&id) {
                let size = section.data.len();
                row.extend(extra.relocs.iter().map(|&(offset, r_type, target)| {
                    let offset = size.saturating_add(offset as usize);
                    reloc(offset, u32::from(r_type), target)
                }));
                row.extend(extra.attached.iter().map(|&attached| {
                    let target = IcfTarget::Section {
                        section: SectionId::new(attached),
                        offset: 0,
                    };
                    reloc(usize::MAX, ATTACHED, target)
                }));
            }
            row
        })
        .collect();
    let mut offsets = Vec::with_capacity(total.saturating_add(1));
    let mut end = 0usize;
    offsets.push(end);
    for row in &rows {
        end = end.saturating_add(row.len());
        offsets.push(end);
    }
    let relocs = Csr::from_parts(offsets, rows.into_iter().flatten().collect())
        .map_err(|error| Error::Internal(format!("ICF relocations: {error}")))?;
    let input = IcfInput::new(sections, relocs)
        .map_err(|error| Error::Internal(format!("ICF input: {error}")))?;
    let result = fold_identical(&input, request.mode);

    let place = |id: SectionId| index.sections.get(id.index()).copied();
    let mut folds = Vec::new();
    let mut edits: Vec<Edit> = Vec::new();
    let mut by_section = HashMap::new();
    for (id, &kept) in result.fold_into().iter().enumerate() {
        let own = SectionId::new(id);
        let (Some(from), Some(to)) = (place(own), place(kept)) else {
            continue;
        };
        if own == kept {
            continue;
        }
        folds.push((from, to));
        for &(section, entry) in extras.get(&id).iter().flat_map(|extra| &extra.entries) {
            let at = *by_section.entry(section).or_insert_with(|| {
                let at = edits.len();
                edits.push(Edit {
                    section,
                    dead: Vec::new(),
                });
                at
            });
            if let Some(edit) = edits.get_mut(at) {
                edit.dead.push(entry);
            }
        }
    }
    // Code section order can differ from the corresponding frame order.
    for edit in &mut edits {
        edit.dead.sort_unstable();
    }
    let mut messages = Vec::new();
    if print {
        let describe = |id: SectionId| {
            place(id)
                .and_then(|(file, _)| {
                    let (_, section) = index.get(id.index())?;
                    let name = String::from_utf8_lossy(&section.name);
                    Some(format!("{}:({name})", index.files.get(file)?.display()))
                })
                .unwrap_or_default()
        };
        for group in result.report().groups() {
            let selected = format!("selected section {}", describe(group.kept));
            let mut message = Diagnostic::new(Severity::Note, selected);
            for &folded in group.folded {
                message = message.note(format!("removing identical section {}", describe(folded)));
            }
            messages.push(message.order(u64::from(group.kept.as_u32())));
        }
    }
    Ok((folds, edits, messages))
}

/// Gives each folded section the place of the one it folded into.
pub fn redirect(files: &[CoffInput<'_>], layout: &mut Layout) {
    for (index, file) in files.iter().enumerate() {
        for section in file.object().iter().flat_map(|parsed| &parsed.sections) {
            let Some((kept, number)) = section.folded else {
                continue;
            };
            let own = section.number.wrapping_sub(1) as usize;
            let kept_at = number.wrapping_sub(1) as usize;
            for table in [&mut layout.rvas, &mut layout.outputs] {
                let value = table.get(kept).and_then(|list| list.get(kept_at)).copied();
                if let Some(value) = value
                    && let Some(slot) = table.get_mut(index).and_then(|list| list.get_mut(own))
                {
                    *slot = value;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::read::consts::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386};
    use super::*;

    #[test]
    fn branches_do_not_take_addresses() {
        let amd64 = |code: &[u8]| {
            let offset = u32::try_from(code.len()).unwrap();
            let data = [code, &[0; 4]].concat();
            takes_address(
                IMAGE_FILE_MACHINE_AMD64,
                IMAGE_REL_AMD64_REL32,
                &data,
                offset,
            )
        };
        assert!(!amd64(&[0xe8]));
        assert!(!amd64(&[0xe9]));
        assert!(!amd64(&[0x0f, 0x85]));
        // lea f(%rip),%rax and %r15; pushq f(%rip).
        assert!(amd64(&[0x48, 0x8d, 0x05]));
        assert!(amd64(&[0x4c, 0x8d, 0x3d]));
        assert!(amd64(&[0xff, 0x35]));
        assert!(amd64(&[]));
        assert!(takes_address(IMAGE_FILE_MACHINE_AMD64, 1, &[0; 8], 0));
        let i386 = |r_type| takes_address(IMAGE_FILE_MACHINE_I386, r_type, &[0; 4], 0);
        assert!(!i386(IMAGE_REL_I386_REL32));
        assert!(i386(6));
    }
}
