//! Which output section statement each contribution goes to.
//!
//! Matching is GNU `ld`'s: a section belongs to the first description, in
//! statement order, whose file and section patterns match it. The rest are
//! orphans, which follow `place_orphan` in `pe.em` and `pep.em`: the output
//! section is named after the part before a `$`; it joins the statement of
//! that name, or starts a statement of its own after `.text`, `.rdata`,
//! `.data` or `.bss`, by its flags, or after the last statement with such
//! flags when the script has no section of that name.

#![deny(clippy::arithmetic_side_effects)]

use hashbrown::HashMap;

use crate::args::OrphanHandling;
use crate::elf::script_layout::engine::{
    SortInfo, SortRule, compare_sections, sort_rule, sort_section_mode,
};
use crate::elf::script_layout::matching::{Desc, DescIndex};
use crate::elf::script_layout::plan::{Item, LayoutScript, OutputStmt, OverlayRole, Statement};
use crate::script::{Expr, OutputSectionType, SectionConstraint, Span};

use super::ScriptInput;
use crate::coff::gc::Verdict;
use crate::coff::inputs::CoffInput;
use crate::coff::layout::{self, LayoutInput, Marker};
use crate::coff::read::consts::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
    IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
};

/// The input section name the runtime pseudo-relocation list goes by, as in
/// GNU `ld`.
pub const PSEUDO_RELOC_SECTION: &[u8] = b".rdata_runtime_pseudo_reloc";
/// The input section name of the SafeSEH table, which GNU `ld` does not
/// have: every script takes it with the read-only data.
pub const SAFESEH_SECTION: &[u8] = b".rdata$zzz_safeseh";

/// The `sub` of orphans added to a statement: after its descriptions.
pub const APPENDED: u16 = u16::MAX;

/// One contribution to an output section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Member {
    /// An input section.
    Input {
        /// Index into the input file list.
        file: u32,
        /// The 1-based COFF section number.
        section: u32,
    },
    /// A common symbol, by index in [`LayoutInput::commons`].
    Common(u32),
    /// A section the linker generates, by index in
    /// [`Placement::generated`].
    Generated(u32),
}

/// A placed contribution.
#[derive(Clone, Copy, Debug)]
pub struct Entry {
    /// What it is.
    pub member: Member,
    /// The description it matched, or [`APPENDED`].
    pub sub: u16,
    /// Size in bytes.
    pub size: u32,
    /// Alignment in bytes.
    pub align: u32,
}

/// A section the linker generates.
#[derive(Clone, Debug)]
pub struct Generated {
    /// The input section name it is matched by.
    pub name: Vec<u8>,
    /// Size in bytes.
    pub size: u32,
    /// Alignment in bytes.
    pub align: u32,
    /// The marker that records where it went, for contents patched in by
    /// position.
    pub marker: Option<Marker>,
}

/// The result of placement.
#[derive(Debug, Default)]
pub struct Placement {
    /// The statement list with the orphans' statements inserted.
    pub statements: Vec<Statement>,
    /// Output statements: the script's, then the orphans'.
    pub outputs: Vec<OutputStmt>,
    /// The contributions of each output, in order.
    pub entries: Vec<Vec<Entry>>,
    /// The union of each output's input `Characteristics`.
    pub flags: Vec<u32>,
    /// The generated sections.
    pub generated: Vec<Generated>,
    /// Input sections a `/DISCARD/` took, as `(file, section)`.
    pub discarded: Vec<(u32, u32)>,
    /// `--orphan-handling` messages, and whether each is an error.
    pub reports: Vec<(String, bool)>,
}

/// Where an orphan goes, by its flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Text,
    Rdata,
    Data,
    Bss,
    /// Debugging information, or no contents flag: at the end.
    Last,
}

impl Kind {
    fn of(name: &[u8], flags: u32) -> Self {
        let has = |bits: u32| flags & bits != 0;
        if layout::is_debug_section(name) {
            Self::Last
        } else if !has(IMAGE_SCN_CNT_CODE | IMAGE_SCN_CNT_INITIALIZED_DATA) {
            if has(IMAGE_SCN_CNT_UNINITIALIZED_DATA) {
                Self::Bss
            } else {
                Self::Last
            }
        } else if has(IMAGE_SCN_MEM_WRITE) {
            Self::Data
        } else if has(IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE) {
            Self::Text
        } else {
            Self::Rdata
        }
    }

    fn anchor(self) -> Option<&'static [u8]> {
        match self {
            Self::Text => Some(b".text"),
            Self::Rdata => Some(b".rdata"),
            Self::Data => Some(b".data"),
            Self::Bss => Some(b".bss"),
            Self::Last => None,
        }
    }

    /// Whether an orphan of this kind may follow an output section of kind
    /// `other`: `lang_output_section_find_by_flags`, which first looks for
    /// the same flags and then drops them one by one.
    fn follows(self, other: Self) -> bool {
        match self {
            Self::Text | Self::Rdata => matches!(other, Self::Text | Self::Rdata),
            Self::Data => !matches!(other, Self::Bss | Self::Last),
            Self::Bss => other != Self::Last,
            Self::Last => false,
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Text => 0,
            Self::Rdata => 1,
            Self::Data => 2,
            Self::Bss => 3,
            Self::Last => 4,
        }
    }
}

/// One contribution on its way to a statement.
struct Candidate<'n> {
    member: Member,
    file: &'n [u8],
    archive: Option<&'n [u8]>,
    name: &'n [u8],
    flags: u32,
    size: u32,
    align: u32,
}

/// An entry with what sorting needs.
struct Keyed<'n> {
    entry: Entry,
    /// 1 for input sections, 2 for common symbols, 3 for generated ones.
    class: u8,
    /// The path of the file, or of its archive.
    path: &'n [u8],
    /// The archive member name.
    member: &'n [u8],
    name: &'n [u8],
}

struct Placer<'p, 'n> {
    out: Placement,
    lists: Vec<Vec<Keyed<'n>>>,
    by_name: ByName,
    /// The last statement created for each [`Kind`].
    last: [Option<u32>; 5],
    handling: OrphanHandling,
    files: &'p [CoffInput<'p>],
}

/// Places every live contribution of the link.
#[must_use]
pub fn place(input: &LayoutInput<'_, '_>, context: &ScriptInput<'_, '_>) -> Placement {
    let script = context.script;
    let (descs, by_name) = descriptions(script);
    let index = DescIndex::new(&descs);

    let mut generated: Vec<Generated> = input
        .synthetic
        .iter()
        .map(|(name, size, align)| Generated {
            name: name.clone(),
            size: *size,
            align: *align,
            marker: None,
        })
        .collect();
    for (name, size, marker) in [
        (
            PSEUDO_RELOC_SECTION,
            input.pseudo_reloc_size,
            Marker::PseudoStart,
        ),
        (SAFESEH_SECTION, input.safe_seh_size, Marker::SafeSehTable),
    ] {
        if size > 0 {
            generated.push(Generated {
                name: name.to_vec(),
                size,
                align: 4,
                marker: Some(marker),
            });
        }
    }

    let count = script.outputs.len();
    let mut placer = Placer {
        out: Placement {
            statements: script.statements.clone(),
            outputs: script.outputs.clone(),
            entries: Vec::new(),
            flags: vec![0; count],
            generated: Vec::new(),
            discarded: Vec::new(),
            reports: Vec::new(),
        },
        lists: (0..count).map(|_| Vec::new()).collect(),
        by_name,
        last: [None; 5],
        handling: context.link.orphan_handling,
        files: input.files,
    };

    // Descriptions first, so that an orphan sees which statements ended up
    // with contents, as in GNU ld.
    let candidates = candidates(input, context, &generated);
    let mut orphans = Vec::new();
    for candidate in candidates {
        let found = find(
            &index,
            &descs,
            candidate.file,
            candidate.archive,
            candidate.name,
        );
        match found {
            Some(desc) => placer.assign(desc.output, desc.sub, candidate),
            None => orphans.push(candidate),
        }
    }
    for orphan in orphans {
        placer.orphan(orphan);
    }
    placer.finish(context, generated.clone())
}

/// Output statements by name.
type ByName = HashMap<Vec<u8>, u32, foldhash::fast::FixedState>;

/// The input section descriptions of a script in statement order, and its
/// output sections.
fn descriptions(script: &LayoutScript) -> (Vec<Desc<'_>>, ByName) {
    let mut descs = Vec::new();
    let mut by_name = HashMap::with_hasher(foldhash::fast::FixedState::with_seed(0x7065_6e61));
    for statement in &script.statements {
        let Statement::Output(index) = statement else {
            continue;
        };
        let Some(output) = script.output(*index) else {
            continue;
        };
        if !output.is_discard() {
            by_name.entry(output.name.clone()).or_insert(*index);
        }
        for item in &output.items {
            if let Item::Input { description, index } = item {
                descs.push(Desc {
                    output: statement_output(statement),
                    sub: *index,
                    keep: description.keep,
                    description,
                });
            }
        }
    }
    (descs, by_name)
}

/// The first description that matches the section `name` of a file.
fn find<'d, 's>(
    index: &DescIndex<'s>,
    descs: &'d [Desc<'s>],
    file: &[u8],
    archive: Option<&[u8]>,
    name: &[u8],
) -> Option<&'d Desc<'s>> {
    index.find(descs, name, |desc| {
        desc.description.matches(file, archive, name).is_some()
    })
}

/// What the script says of each input section it matches, for
/// `--gc-sections`; an orphan it leaves to its name.
#[must_use]
pub fn verdicts(
    files: &[CoffInput<'_>],
    script: &LayoutScript,
    handling: OrphanHandling,
) -> HashMap<(u32, u32), Verdict> {
    let (descs, _) = descriptions(script);
    let index = DescIndex::new(&descs);
    let mut out = HashMap::default();
    for (at, input) in files.iter().enumerate() {
        let Some(parsed) = input.object() else {
            continue;
        };
        let at = u32::try_from(at).unwrap_or(u32::MAX);
        let (file, archive) = file_names(input);
        for section in parsed.sections.iter().filter(|section| section.is_live()) {
            let verdict = match find(&index, &descs, file, archive, &section.name) {
                Some(desc)
                    if script
                        .output(desc.output)
                        .is_some_and(OutputStmt::is_discard) =>
                {
                    Verdict::Discard
                }
                Some(desc) if desc.keep => Verdict::Keep,
                Some(_) => Verdict::Place,
                None if handling == OrphanHandling::Discard => Verdict::Discard,
                None => continue,
            };
            out.insert((at, section.number), verdict);
        }
    }
    out
}

/// The output section the script puts each input section it matches in, and
/// whether that is in `KEEP`, for `--icf`.
#[must_use]
pub fn places(files: &[CoffInput<'_>], script: &LayoutScript) -> HashMap<(u32, u32), (u32, bool)> {
    let (descs, _) = descriptions(script);
    let index = DescIndex::new(&descs);
    let mut out = HashMap::default();
    for (at, input) in files.iter().enumerate() {
        let Some(parsed) = input.object() else {
            continue;
        };
        let at = u32::try_from(at).unwrap_or(u32::MAX);
        let (file, archive) = file_names(input);
        for section in parsed.sections.iter().filter(|section| section.is_live()) {
            if let Some(desc) = find(&index, &descs, file, archive, &section.name) {
                out.insert((at, section.number), (desc.output, desc.keep));
            }
        }
    }
    out
}

fn statement_output(statement: &Statement) -> u32 {
    match statement {
        Statement::Output(index) => *index,
        _ => u32::MAX,
    }
}

/// The name a pattern sees for a file: the member name of an archive
/// member, with the archive's path, or the path.
fn file_names<'n>(file: &'n CoffInput<'_>) -> (&'n [u8], Option<&'n [u8]>) {
    match file.file {
        Some(file) => {
            let path = file.path().as_os_str().as_encoded_bytes();
            match file.member() {
                Some(member) => (member.as_bytes(), Some(path)),
                None => (path, None),
            }
        }
        None => (b"", None),
    }
}

/// Every contribution, in input order: the input sections, the common
/// symbols, then the generated sections.
fn candidates<'n>(
    input: &'n LayoutInput<'_, '_>,
    context: &ScriptInput<'_, '_>,
    generated: &'n [Generated],
) -> Vec<Candidate<'n>> {
    let mut list = Vec::new();
    for (index, file) in input.files.iter().enumerate() {
        let Some(parsed) = file.object() else {
            continue;
        };
        let (name, archive) = file_names(file);
        for section in &parsed.sections {
            if !section.is_live() {
                continue;
            }
            list.push(Candidate {
                member: Member::Input {
                    file: u32::try_from(index).unwrap_or(u32::MAX),
                    section: section.number,
                },
                file: name,
                archive,
                name: &section.name,
                flags: section.header.characteristics,
                size: section.size,
                align: section.align.max(1),
            });
        }
    }
    for (index, common) in input.commons.iter().enumerate() {
        let definition = context.symbols.definition(common.symbol);
        let (file, archive) = input
            .files
            .get(definition.file.index())
            .map_or((&b""[..], None), file_names);
        list.push(Candidate {
            member: Member::Common(u32::try_from(index).unwrap_or(u32::MAX)),
            file,
            archive,
            name: b"COMMON",
            flags: IMAGE_SCN_CNT_UNINITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            size: common.size,
            align: common.align.max(1),
        });
    }
    for (index, section) in generated.iter().enumerate() {
        list.push(Candidate {
            member: Member::Generated(u32::try_from(index).unwrap_or(u32::MAX)),
            file: b"",
            archive: None,
            name: &section.name,
            flags: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            size: section.size,
            align: section.align.max(1),
        });
    }
    list
}

impl<'n> Placer<'_, 'n> {
    fn assign(&mut self, output: u32, sub: u16, candidate: Candidate<'n>) {
        let index = output as usize;
        if self
            .out
            .outputs
            .get(index)
            .is_some_and(OutputStmt::is_discard)
        {
            if let Member::Input { file, section } = candidate.member {
                self.out.discarded.push((file, section));
            }
            return;
        }
        if let Some(flags) = self.out.flags.get_mut(index) {
            *flags |= candidate.flags;
        }
        if let Some(list) = self.lists.get_mut(index) {
            list.push(Keyed {
                entry: Entry {
                    member: candidate.member,
                    sub,
                    size: candidate.size,
                    align: candidate.align,
                },
                class: match candidate.member {
                    Member::Input { .. } => 1,
                    Member::Common(_) => 2,
                    Member::Generated(_) => 3,
                },
                path: candidate.archive.unwrap_or(candidate.file),
                member: if candidate.archive.is_some() {
                    candidate.file
                } else {
                    b""
                },
                name: candidate.name,
            });
        }
    }

    fn orphan(&mut self, candidate: Candidate<'n>) {
        // Common symbols nothing takes go into `.bss`.
        let name: &[u8] = match candidate.member {
            Member::Common(_) => b".bss",
            _ => layout::orphan_name(candidate.name),
        };
        if let Member::Input { file, section } = candidate.member {
            let shown = || {
                format!(
                    "orphan section `{}' from `{}'",
                    String::from_utf8_lossy(candidate.name),
                    self.files
                        .get(file as usize)
                        .map_or_else(String::new, CoffInput::display)
                )
            };
            match self.handling {
                OrphanHandling::Warn => {
                    let message = format!(
                        "{} being placed in section `{}'",
                        shown(),
                        String::from_utf8_lossy(name)
                    );
                    self.out.reports.push((message, false));
                }
                OrphanHandling::Error => {
                    let message = format!("unplaced {}", shown());
                    self.out.reports.push((message, true));
                }
                OrphanHandling::Discard => {
                    self.out.discarded.push((file, section));
                    return;
                }
                _ => {}
            }
        }
        let output = match self.by_name.get(name) {
            Some(&output) => output,
            None => {
                // GNU ld makes `.edata` and `.reloc` without a read-only
                // flag, so as orphans they follow the data.
                let writable = match candidate.member {
                    Member::Generated(_) if !candidate.name.starts_with(b".rdata") => {
                        IMAGE_SCN_MEM_WRITE
                    }
                    _ => 0,
                };
                self.create(name, candidate.flags | writable)
            }
        };
        self.assign(output, APPENDED, candidate);
    }

    /// A statement for the orphans named `name`.
    fn create(&mut self, name: &[u8], flags: u32) -> u32 {
        let index = u32::try_from(self.out.outputs.len()).unwrap_or(u32::MAX);
        let kind = Kind::of(name, flags);
        let at = self.position(kind);
        self.out.outputs.push(OutputStmt {
            name: name.to_vec(),
            span: Span::default(),
            address: Some(Expr::Align(Box::new(Expr::Symbol(
                b"__section_alignment__".to_vec(),
            )))),
            section_type: OutputSectionType::Normal,
            load_address: None,
            align: None,
            align_with_input: false,
            subalign: None,
            constraint: SectionConstraint::None,
            items: Vec::new(),
            region: None,
            load_region: None,
            phdrs: Vec::new(),
            fill: None,
            overlay: OverlayRole::None,
            update_dot: None,
        });
        self.out.flags.push(0);
        self.lists.push(Vec::new());
        self.out.statements.insert(at, Statement::Output(index));
        self.by_name.insert(name.to_vec(), index);
        if let Some(last) = self.last.get_mut(kind.index()) {
            *last = Some(index);
        }
        index
    }

    fn position_of(&self, output: u32) -> Option<usize> {
        self.out
            .statements
            .iter()
            .position(|statement| *statement == Statement::Output(output))
    }

    /// Where a new statement of `kind` goes in the statement list.
    fn position(&self, kind: Kind) -> usize {
        let end = self.out.statements.len();
        if let Some(at) = self
            .last
            .get(kind.index())
            .copied()
            .flatten()
            .and_then(|last| self.position_of(last))
        {
            return at.saturating_add(1);
        }
        let Some(anchor) = kind.anchor() else {
            return end;
        };
        let after = self
            .by_name
            .get(anchor)
            .copied()
            .or_else(|| self.by_flags(kind));
        match after.and_then(|after| self.position_of(after)) {
            Some(at) => self.after(at),
            None => end,
        }
    }

    /// The last statement whose contents are like `kind`'s.
    fn by_flags(&self, kind: Kind) -> Option<u32> {
        let kinds = || {
            self.out.statements.iter().rev().filter_map(|statement| {
                let Statement::Output(index) = statement else {
                    return None;
                };
                let at = *index as usize;
                let output = self.out.outputs.get(at)?;
                let flags = self.out.flags.get(at).copied()?;
                (flags != 0 && !output.is_discard() && !output.is_noalloc_type())
                    .then(|| (*index, Kind::of(&output.name, flags)))
            })
        };
        kinds()
            .find(|&(_, other)| other == kind)
            .or_else(|| kinds().find(|&(_, other)| kind.follows(other)))
            .map(|(index, _)| index)
    }

    /// GNU `ld`'s `insert_os_after`: after the statement at `start` and the
    /// assignments that follow it, but before an assignment to `.`, which
    /// belongs to the next output section.
    fn after(&self, start: usize) -> usize {
        let mut dot: Option<usize> = None;
        let mut position = start.saturating_add(1);
        while let Some(statement) = self.out.statements.get(position) {
            match statement {
                Statement::Assign { assignment, .. } if dot.is_none() && assignment.is_dot() => {
                    dot = Some(position);
                }
                Statement::Output(_) => return dot.unwrap_or(position),
                _ => {}
            }
            position = position.saturating_add(1);
        }
        dot.unwrap_or(position)
    }

    /// Orders every output's contributions.
    fn finish(mut self, context: &ScriptInput<'_, '_>, generated: Vec<Generated>) -> Placement {
        let sort_section = sort_section_mode(context.link);
        let mut entries = Vec::with_capacity(self.lists.len());
        for (list, output) in self.lists.into_iter().zip(&self.out.outputs) {
            entries.push(order(list, output, sort_section));
        }
        self.out.entries = entries;
        self.out.generated = generated;
        self.out
    }
}

/// The contributions of one output section, in order: by description, then
/// by its sort keywords, then in input order.
fn order(
    list: Vec<Keyed<'_>>,
    output: &OutputStmt,
    sort_section: crate::script::SortMode,
) -> Vec<Entry> {
    let mut rules: HashMap<u16, Option<SortRule>, foldhash::fast::FixedState> =
        HashMap::with_hasher(foldhash::fast::FixedState::with_seed(0x7065_7275));
    let (mut described, appended): (Vec<_>, Vec<_>) = list
        .into_iter()
        .partition(|keyed| keyed.entry.sub != APPENDED);
    for keyed in &described {
        rules
            .entry(keyed.entry.sub)
            .or_insert_with(|| sort_rule(output, keyed.entry.sub, sort_section));
    }
    // The sort is stable, and the list is in input order.
    let info = |keyed: &Keyed<'_>| -> (u8, u64) { (keyed.class, u64::from(keyed.entry.align)) };
    described.sort_by(|a, b| {
        a.entry.sub.cmp(&b.entry.sub).then_with(|| {
            let Some(rule) = rules.get(&a.entry.sub).copied().flatten() else {
                return core::cmp::Ordering::Equal;
            };
            let sort_info = |keyed: &Keyed<'_>| {
                let (class, align) = info(keyed);
                SortInfo {
                    class,
                    file: b"",
                    member: b"",
                    name: b"",
                    align,
                    id: 0,
                }
            };
            let left = SortInfo {
                name: a.name,
                ..sort_info(a)
            };
            let right = SortInfo {
                name: b.name,
                ..sort_info(b)
            };
            let files = if rule.files {
                a.path.cmp(b.path).then(a.member.cmp(b.member))
            } else {
                core::cmp::Ordering::Equal
            };
            files.then_with(|| compare_sections(rule, &left, &right))
        })
    });
    let mut out: Vec<Entry> = described.into_iter().map(|keyed| keyed.entry).collect();

    // `place_orphan` sorts the orphans with a `$` in their names among
    // themselves, where the first of them stands.
    let grouped = |keyed: &Keyed<'_>| keyed.name.contains(&b'$');
    let first = appended.iter().position(grouped).unwrap_or(appended.len());
    let mut before = appended;
    let rest = before.split_off(first);
    let (mut sorted, after): (Vec<_>, Vec<_>) = rest.into_iter().partition(grouped);
    sorted.sort_by(|a, b| a.name.cmp(b.name));
    out.extend(
        before
            .into_iter()
            .chain(sorted)
            .chain(after)
            .map(|keyed| keyed.entry),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: u32 = IMAGE_SCN_MEM_READ;
    const W: u32 = IMAGE_SCN_MEM_WRITE;
    const DATA: u32 = IMAGE_SCN_CNT_INITIALIZED_DATA;

    #[test]
    fn kinds_follow_the_flags() {
        assert_eq!(Kind::of(b".x", IMAGE_SCN_CNT_CODE | R), Kind::Text);
        assert_eq!(Kind::of(b".x", IMAGE_SCN_CNT_CODE | R | W), Kind::Data);
        assert_eq!(Kind::of(b".x", DATA | R), Kind::Rdata);
        assert_eq!(
            Kind::of(b".x", IMAGE_SCN_CNT_UNINITIALIZED_DATA | R | W),
            Kind::Bss
        );
        assert_eq!(Kind::of(b".x", R), Kind::Last);
        assert_eq!(Kind::of(b".debug_info", DATA | R), Kind::Last);
        assert!(Kind::Rdata.follows(Kind::Text));
        assert!(!Kind::Rdata.follows(Kind::Data));
        assert!(Kind::Bss.follows(Kind::Data));
        assert!(!Kind::Data.follows(Kind::Bss));
    }

    #[test]
    fn grouped_orphans_sort_where_the_first_one_stands() {
        let keyed = |name: &'static [u8], number: u32| Keyed {
            entry: Entry {
                member: Member::Input {
                    file: 1,
                    section: number,
                },
                sub: APPENDED,
                size: 1,
                align: 1,
            },
            class: 1,
            path: b"a.o",
            member: b"",
            name,
        };
        let script = crate::script::parse_script(
            b"SECTIONS { .x : { *(.x) } }",
            std::path::Path::new("t"),
            &mut crate::script::NoIncludes,
        )
        .unwrap();
        let mut builder = crate::elf::script_layout::plan::Builder::default();
        builder.add(&script).unwrap();
        let plan = builder.finish().unwrap();
        let list = vec![
            keyed(b".x", 1),
            keyed(b".x$c", 2),
            keyed(b".x", 3),
            keyed(b".x$a", 4),
        ];
        let numbers: Vec<u32> = order(list, &plan.outputs[0], crate::script::SortMode::None)
            .iter()
            .map(|entry| match entry.member {
                Member::Input { section, .. } => section,
                _ => 0,
            })
            .collect();
        assert_eq!(numbers, [1, 4, 2, 3]);
    }
}
