//! `--gc-sections` for PE images and relocatable COFF objects.
//!
//! GNU `ld` marks from the sections its scripts `KEEP`, among them `.pdata`,
//! and through them every function of an x86-64 program, so it removes very
//! little there. qld starts from the same roots, but takes unwind
//! information for what it is, a description of code:
//!
//! | Section | Kept when |
//! | --- | --- |
//! | `.text*`, `.data*`, `.rdata*`, `.rodata*`, `.bss*`, `.gnu.linkonce.*`, `.gcc_except_table*`, `.xdata*`, and any COMDAT section | a kept section refers to it |
//! | `.pdata*` | it describes code that is kept |
//! | `.eh_frame*` | the same, entry by entry: the others are neutralized |
//! | an associative COMDAT section | its parent is kept, or it is referred to |
//! | debugging information | anything of the same object is kept |
//! | anything else: `.ctors`, `.CRT$*`, `.tls*`, `.idata$*`, `.rsrc*`, sections the program names itself | always |
//!
//! In a linker script, `KEEP` makes a root of what it holds, and a section
//! the script places by another name without `KEEP` may go. The names the
//! table's last row lists stay without it.
//!
//! References start from the entry point, the exports, `-u`, `-include:`,
//! what a script reads, and the two structures the image's header points at
//! ([`Request::roots`]). A reference follows the fallbacks
//! [`Addresses::value`](super::reloc::Addresses::value) follows, all the
//! way: a weak external keeps its default definition as well.
//!
//! A dropped section is one with [`InputSection::live`] unset. Nothing that
//! is kept refers to it but debugging information, whose fields keep their
//! addend.
//!
//! [`InputSection::live`]: super::object::InputSection::live

#![deny(clippy::arithmetic_side_effects)]

use std::borrow::Cow;

use hashbrown::{HashMap, HashSet};

use crate::diag::{Diagnostic, DiagnosticSink, Severity};
use crate::ids::{FileId, SymbolId};
use crate::symbols::{DefinitionKind, Resolution, SymbolTable};

use super::ec::{self, HybridMap, hybrid};
use super::inputs::CoffInput;
use super::object::{
    GlobalKind, InputSection, ParsedObject, RecordTarget, SectionKind, SynthReloc,
};
use super::read::consts::IMAGE_COMDAT_SELECT_ASSOCIATIVE;

/// An input section: the index of its file, and its 1-based number.
type Section = (usize, u32);

/// What [`mark`] works on.
#[derive(Debug)]
pub struct Request<'r, 'a> {
    /// The global symbol table.
    pub symbols: &'r SymbolTable<'a>,
    /// The inputs.
    pub files: &'r [CoffInput<'a>],
    /// The resolution result.
    pub resolution: &'r Resolution<'a>,
    /// What undefined symbols stand for.
    pub aliases: &'r HashMap<SymbolId, SymbolId>,
    /// In an ARM64EC image, `__imp_f` and what x86-64 code means by it.
    pub x64_imports: &'r HashMap<SymbolId, SymbolId>,
    /// The ARM64EC thunks of the inputs.
    pub hybrid: &'r HybridMap,
    /// The names of the symbols the image must have, and whether each is in
    /// the native namespace of an ARM64X link.
    pub roots: &'r [(Vec<u8>, bool)],
    /// What a linker script says of a section; `None` where the built-in
    /// layout decides.
    pub verdicts: &'r HashMap<(u32, u32), Verdict>,
}

impl Request<'_, '_> {
    /// The input section that defines a symbol.
    fn definition(&self, id: SymbolId) -> Option<Section> {
        let definition = self.symbols.definition(id);
        if definition.kind != DefinitionKind::Regular || !self.resolution.is_live(definition.file) {
            return None;
        }
        let file = definition.file.index();
        let globals = &self.files.get(file)?.object()?.globals;
        match globals.get(definition.index as usize)?.kind {
            GlobalKind::Defined { section, .. } => Some((file, section)),
            _ => None,
        }
    }

    /// A partial link has no implicit entry. An absolute symbol, an
    /// unresolved reference or an unused archive definition cannot root it.
    pub(super) fn has_root(
        &self,
        options: &crate::args::LinkOptions,
        glob_roots: &[SymbolId],
    ) -> bool {
        options
            .entry
            .iter()
            .chain(&options.undefined)
            .chain(&options.require_defined)
            .filter_map(|name| self.symbols.lookup(&hybrid::symbol(name.as_bytes(), false)))
            .chain(glob_roots.iter().copied())
            .any(|id| {
                let mut next = Some(id);
                for _ in 0..16 {
                    let Some(id) = next else { break };
                    if let Some((file, number)) = self.definition(id) {
                        return self
                            .files
                            .get(file)
                            .and_then(CoffInput::object)
                            .and_then(|parsed| parsed.section(number))
                            .is_some_and(InputSection::is_live);
                    }
                    next = self.aliases.get(&id).copied();
                }
                false
            })
    }
}

/// What a linker script says of an input section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// It is in `KEEP`.
    Keep,
    /// It is placed, without `KEEP`.
    Place,
    /// It is discarded, whatever refers to it.
    Discard,
}

/// How the collector treats an input section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// Kept when something refers to it.
    Collect,
    /// Always kept.
    Root,
    /// Kept with the code it describes.
    Unwind,
    /// DWARF call frame information, kept entry by entry.
    Frames,
    /// Kept with the rest of its object.
    Debug,
    /// Discarded by the script: its references count for nothing.
    Discard,
}

/// The sections that hold what a program's own code refers to, by name:
/// each is the name itself, or followed by `$` or `.` and more.
const COLLECTED: &[&[u8]] = &[
    b".text",
    b".data",
    b".rdata",
    b".rodata",
    b".bss",
    b".xdata",
    b".gcc_except_table",
    b".gnu.linkonce.t",
    b".gnu.linkonce.d",
    b".gnu.linkonce.r",
    b".gnu.linkonce.b",
    b".hexpthk",
    b".wowthk",
];

/// Whether `name` is `base`, or `base$...` or `base....`.
fn is_part(name: &[u8], base: &[u8]) -> bool {
    name.strip_prefix(base)
        .is_some_and(|rest| matches!(rest.first(), None | Some(b'$' | b'.')))
}

/// Whether the runtime or the loader finds the section by where it is, so
/// that nothing need refer to it.
#[must_use]
pub fn is_found_by_place(name: &[u8]) -> bool {
    [
        &b".ctor"[..],
        b".ctors",
        b".dtor",
        b".dtors",
        b".CRT",
        b".tls",
        b".idata",
        b".didat",
        b".edata",
        b".rsrc",
        b".init",
        b".fini",
        b".jcr",
        b".vectors",
        b".buildid",
    ]
    .iter()
    .any(|base| is_part(name, base))
        || name == super::script::place::PSEUDO_RELOC_SECTION
}

impl Class {
    fn of(section: &InputSection<'_>, verdict: Option<Verdict>) -> Self {
        let name: &[u8] = &section.name;
        if verdict == Some(Verdict::Discard) {
            Self::Discard
        } else if super::layout::is_debug_section(name) {
            Self::Debug
        } else if name.starts_with(b".pdata") {
            Self::Unwind
        } else if name.starts_with(b".eh_frame") {
            Self::Frames
        } else if is_found_by_place(name) {
            Self::Root
        } else if name.starts_with(b".xdata") {
            Self::Collect
        } else if verdict == Some(Verdict::Keep) {
            Self::Root
        } else if verdict == Some(Verdict::Place)
            || section.header.is_comdat()
            || COLLECTED.iter().any(|base| is_part(name, base))
        {
            Self::Collect
        } else {
            Self::Root
        }
    }
}

/// What to do once a section is kept.
#[derive(Clone, Copy, Debug)]
enum Follower {
    /// Keep another section.
    Section(Section),
    /// Keep an entry of [`Marker::frames`].
    Frame(usize),
}

/// A frame description entry of an `.eh_frame` section.
#[derive(Clone, Debug)]
pub(super) struct Frame {
    section: Section,
    /// The offset of the address of the code.
    pub(super) pc: u32,
    /// The offset past the entry.
    pub(super) end: u32,
    /// Its common entry, past the length.
    pub(super) common: (u32, u32),
    /// The symbol records it refers to, and its common entry does.
    records: Vec<u32>,
}

/// An `.eh_frame` section with entries to neutralize.
#[derive(Clone, Debug)]
pub(super) struct Edit {
    pub(super) section: Section,
    /// The entries: where the address of the code is, and the end.
    pub(super) dead: Vec<(u32, u32)>,
}

/// What [`mark`] found.
#[derive(Debug, Default)]
pub struct Outcome {
    /// The sections to drop.
    dead: Vec<Section>,
    edits: Vec<Edit>,
    referenced: HashSet<SymbolId, foldhash::fast::FixedState>,
    reasons: Vec<Diagnostic>,
}

impl Outcome {
    /// A reference from a live section, an alias, or a linker root.
    pub(super) fn referenced(&self, id: SymbolId) -> bool {
        self.referenced.contains(&id)
    }
}

/// First reference to each section in breadth-first order. Roots need
/// no parent. Only requested explanations allocate this table.
#[derive(Default)]
struct Paths {
    parent: HashMap<Section, Section>,
    current: Option<Section>,
}

impl Paths {
    fn record(&mut self, section: Section) {
        if let Some(from) = self.current {
            self.parent.insert(section, from);
        }
    }
}

struct Marker<'r, 'a> {
    request: &'r Request<'r, 'a>,
    /// Whether each input section is kept, by file and number less 1.
    live: Vec<Vec<bool>>,
    /// The class of each input section, in the same order; `None` for one
    /// that is not in the link.
    classes: Vec<Vec<Option<Class>>>,
    followers: HashMap<Section, Vec<Follower>, foldhash::fast::FixedState>,
    frames: Vec<Frame>,
    frame_live: Vec<bool>,
    seen: HashSet<SymbolId, foldhash::fast::FixedState>,
    pending: Vec<Section>,
    paths: Option<Paths>,
}

/// The relocations of a section: offset, type and symbol record.
pub(super) fn relocations<'s>(
    parsed: &'s ParsedObject<'_>,
    section: &'s InputSection<'_>,
) -> impl Iterator<Item = (u32, u16, u32)> + 's {
    // Stream regular and synthetic records in place. Most callers only
    // need the target index and visit each record exactly once.
    let (synthetic, raw) = if section.synthetic {
        (section.relocs.as_slice(), None)
    } else {
        // A malformed table is reported when the section is relocated.
        let raw = parsed
            .object
            .as_ref()
            .and_then(|object| object.relocations(&section.header).ok());
        (&[][..], raw)
    };
    synthetic
        .iter()
        .map(|r| (r.offset, r.r_type, r.target))
        .chain(
            raw.unwrap_or_default()
                .iter()
                .map(|r| (r.virtual_address, r.r_type, r.symbol_table_index)),
        )
}

/// Finds the sections the image does not need.
#[must_use]
pub fn mark(request: &Request<'_, '_>) -> Outcome {
    mark_with_reasons(request, &[], &[], 0..0)
}

pub(super) fn mark_with_reasons(
    request: &Request<'_, '_>,
    patterns: &[String],
    glob_roots: &[SymbolId],
    optional: std::ops::Range<usize>,
) -> Outcome {
    let mut marker = Marker::new(request, !patterns.is_empty());
    let mut out = Outcome::default();
    for (file_index, file) in request.files.iter().enumerate() {
        if file.internal.names.is_empty() {
            continue;
        }
        let ids = request.resolution.symbol_ids(FileId::new(file_index));
        for (index, &id) in ids.iter().enumerate() {
            if file.internal.uses.get(index) == Some(&crate::symbols::SymbolUse::Ignore) {
                continue;
            }
            // An unfulfilled -u requests archive extraction only. Let a
            // relocation in live code mark it if it really is required.
            if file_index == 0
                && optional.contains(&index)
                && matches!(
                    request.symbols.definition_kind(id),
                    DefinitionKind::Undefined | DefinitionKind::Lazy
                )
                && !request.aliases.contains_key(&id)
                && !request.x64_imports.contains_key(&id)
            {
                continue;
            }
            marker.symbol(id);
        }
    }
    for (name, native) in request.roots {
        if let Some(id) = request.symbols.lookup(&hybrid::symbol(name, *native)) {
            marker.symbol(id);
        }
    }
    for &id in glob_roots {
        marker.symbol(id);
    }
    marker.run();
    marker.debug();
    if let Some(paths) = &marker.paths {
        out.reasons = marker.explain(paths, patterns);
    }
    for (file, list) in marker.live.iter().enumerate() {
        for (index, live) in list.iter().enumerate() {
            let known = marker.classes.get(file).and_then(|list| list.get(index));
            if !live && matches!(known, Some(Some(_))) {
                let number = u32::try_from(index).unwrap_or(u32::MAX).saturating_add(1);
                out.dead.push((file, number));
            }
        }
    }
    for (frame, live) in marker.frames.iter().zip(&marker.frame_live) {
        let (file, number) = frame.section;
        if *live || !marker.is_live(file, number) {
            continue;
        }
        let place = (frame.pc, frame.end);
        match out.edits.last_mut() {
            Some(edit) if edit.section == frame.section => edit.dead.push(place),
            _ => out.edits.push(Edit {
                section: frame.section,
                dead: vec![place],
            }),
        }
    }
    out.referenced = marker.seen;
    out
}

impl<'r, 'a> Marker<'r, 'a> {
    fn new(request: &'r Request<'r, 'a>, explain: bool) -> Self {
        let mut marker = Self {
            request,
            live: Vec::with_capacity(request.files.len()),
            classes: Vec::with_capacity(request.files.len()),
            followers: HashMap::with_hasher(foldhash::fast::FixedState::with_seed(0x7065_6763)),
            frames: Vec::new(),
            frame_live: Vec::new(),
            seen: HashSet::with_hasher(foldhash::fast::FixedState::with_seed(0x7065_6763)),
            pending: Vec::new(),
            paths: explain.then(Paths::default),
        };
        for (index, file) in request.files.iter().enumerate() {
            let sections = file
                .object()
                .filter(|_| request.resolution.is_live(FileId::new(index)))
                .map_or(&[][..], |parsed| &parsed.sections);
            let at = u32::try_from(index).unwrap_or(u32::MAX);
            marker.live.push(vec![false; sections.len()]);
            marker.classes.push(
                sections
                    .iter()
                    .map(|section| {
                        let verdict = request.verdicts.get(&(at, section.number)).copied();
                        section.is_live().then(|| Class::of(section, verdict))
                    })
                    .collect(),
            );
        }
        for (index, file) in request.files.iter().enumerate() {
            let Some(parsed) = file.object() else {
                continue;
            };
            for section in &parsed.sections {
                let own = (index, section.number);
                let Some(class) = marker.class(own) else {
                    continue;
                };
                if let Some(comdat) = section.comdat
                    && comdat.selection == IMAGE_COMDAT_SELECT_ASSOCIATIVE
                    && !matches!(class, Class::Debug | Class::Discard)
                {
                    marker.follow((index, comdat.associative), Follower::Section(own));
                }
                match class {
                    Class::Root => marker.section(own),
                    Class::Unwind => marker.unwind(own, parsed, section),
                    Class::Frames => marker.call_frames(own, parsed, section),
                    Class::Collect | Class::Debug | Class::Discard => {}
                }
            }
        }
        marker
    }

    fn class(&self, (file, number): Section) -> Option<Class> {
        *self
            .classes
            .get(file)?
            .get(number.checked_sub(1)? as usize)?
    }

    fn is_live(&self, file: usize, number: u32) -> bool {
        number
            .checked_sub(1)
            .and_then(|at| self.live.get(file)?.get(at as usize))
            .is_some_and(|live| *live)
    }

    fn follow(&mut self, section: Section, follower: Follower) {
        self.followers.entry(section).or_default().push(follower);
    }

    /// An exception table: it stays with any code it describes. One that
    /// names no code stays.
    fn unwind(&mut self, own: Section, parsed: &'r ParsedObject<'a>, section: &InputSection<'a>) {
        let mut any = false;
        for (_, _, record) in relocations(parsed, section) {
            let Some(target) = self.target(own.0, record) else {
                continue;
            };
            // The unwind data is not what the table describes.
            let is_data = self
                .request
                .files
                .get(target.0)
                .and_then(CoffInput::object)
                .and_then(|parsed| parsed.section(target.1))
                .is_some_and(|target| {
                    target.name.starts_with(b".xdata") || target.name.starts_with(b".pdata")
                });
            if !is_data {
                any = true;
                self.follow(target, Follower::Section(own));
            }
        }
        if !any && section.size > 0 {
            self.section(own);
        }
    }

    /// Call frame information: each entry stays with the function it
    /// describes. What cannot be read stays whole.
    fn call_frames(
        &mut self,
        own: Section,
        parsed: &'r ParsedObject<'a>,
        section: &InputSection<'a>,
    ) {
        let relocs: Vec<_> = relocations(parsed, section).collect();
        let frames = read_frames(own, &section.data, &relocs).unwrap_or_default();
        if frames.is_empty() {
            self.section(own);
            return;
        }
        for (frame, code) in frames {
            let at = self.frames.len();
            let target = self.target(own.0, code);
            self.frames.push(frame);
            self.frame_live.push(false);
            match target {
                Some(target) => self.follow(target, Follower::Frame(at)),
                // The code is no section of the link: a function another
                // copy of which was kept, which the entry is dead for, or
                // something of the linker's.
                None if self.is_lost(own.0, code) => {}
                None => self.frame(at),
            }
        }
    }

    /// Whether a record is in a section of the file that the link lost to
    /// another copy.
    fn is_lost(&self, file: usize, record: u32) -> bool {
        self.request
            .files
            .get(file)
            .and_then(CoffInput::object)
            .is_some_and(|parsed| {
                matches!(parsed.targets.get(record as usize),
                    Some(&RecordTarget::Local { section, .. })
                        if parsed.section(section).is_some_and(|s| !s.is_live()))
            })
    }

    fn live_mut(&mut self, (file, number): Section) -> Option<&mut bool> {
        self.live
            .get_mut(file)?
            .get_mut(number.checked_sub(1)? as usize)
    }

    /// Keeps a section.
    fn section(&mut self, section: Section) {
        if self.class(section).is_none() {
            return;
        }
        if let Some(live) = self.live_mut(section)
            && !std::mem::replace(live, true)
        {
            if let Some(paths) = &mut self.paths {
                paths.record(section);
            }
            self.pending.push(section);
        }
    }

    /// Keeps an entry of `.eh_frame`.
    fn frame(&mut self, at: usize) {
        let Some(live) = self.frame_live.get_mut(at) else {
            return;
        };
        if std::mem::replace(live, true) {
            return;
        }
        let Some(frame) = self.frames.get(at) else {
            return;
        };
        let section = frame.section;
        let records = frame.records.clone();
        if let Some(live) = self.live_mut(section)
            && !std::mem::replace(live, true)
            && let Some(paths) = &mut self.paths
        {
            paths.record(section);
        }
        for record in records {
            self.record(section.0, record);
        }
    }

    /// Keeps what a symbol record refers to.
    fn record(&mut self, file: usize, record: u32) {
        let Some(parsed) = self.request.files.get(file).and_then(CoffInput::object) else {
            return;
        };
        match parsed.targets.get(record as usize) {
            Some(&RecordTarget::Local { section, .. }) => self.section((file, section)),
            Some(&RecordTarget::Global(slot)) => {
                let ids = self.request.resolution.symbol_ids(FileId::new(file));
                if let Some(&id) = ids.get(slot as usize) {
                    self.symbol(id);
                }
            }
            _ => {}
        }
    }

    /// The input section a symbol record is in.
    fn target(&self, file: usize, record: u32) -> Option<Section> {
        let parsed = self.request.files.get(file)?.object()?;
        let section = match *parsed.targets.get(record as usize)? {
            RecordTarget::Local { section, .. } => (file, section),
            RecordTarget::Global(slot) => {
                let ids = self.request.resolution.symbol_ids(FileId::new(file));
                let mut id = *ids.get(slot as usize)?;
                let mut hops = 0u32;
                loop {
                    if let Some(section) = self.request.definition(id) {
                        break section;
                    }
                    hops = hops.saturating_add(1);
                    id = *self.request.aliases.get(&id).filter(|_| hops < 16)?;
                }
            }
            _ => return None,
        };
        self.class(section).map(|_| section)
    }

    /// Keeps what a symbol stands for.
    fn symbol(&mut self, id: SymbolId) {
        let request = self.request;
        let mut next = Some(id);
        while let Some(id) = next {
            if !self.seen.insert(id) {
                return;
            }
            if let Some(section) = self.request.definition(id) {
                self.section(section);
            }
            if let Some(&regular) = request.x64_imports.get(&id) {
                self.symbol(regular);
            }
            // The checker of an import passes on its exit thunk.
            let name = request.symbols.name(id);
            if let Some(function) = name.bytes().strip_prefix(ec::EXIT_PREFIX)
                && let Some((file, record)) = request.hybrid.exit_thunk(function)
            {
                self.record(file, record);
            }
            next = request.aliases.get(&id).copied();
        }
    }

    fn run(&mut self) {
        if self.paths.is_none() {
            while let Some(section) = self.pending.pop() {
                self.visit(section);
            }
            return;
        }
        // Append newly marked sections to the queue. Visit roots before
        // their children so a short reference chain wins over a longer one.
        let mut head = 0usize;
        while let Some(&section) = self.pending.get(head) {
            if let Some(paths) = &mut self.paths {
                paths.current = Some(section);
            }
            self.visit(section);
            head = head.saturating_add(1);
        }
    }

    fn explain(&self, paths: &Paths, patterns: &[String]) -> Vec<Diagnostic> {
        let selectors = crate::script::PatternSet::sections(patterns);
        let symbols = self.request.symbols;
        let mut reasons = Vec::new();
        for id in symbols.ids() {
            let name = symbols.name(id);
            if !selectors.matches(name.bytes()) {
                continue;
            }
            let Some(mut section) = self.request.definition(id) else {
                continue;
            };
            let message = if self.is_live(section.0, section.1)
                && self.class(section) != Some(Class::Discard)
            {
                let mut message =
                    Diagnostic::new(Severity::Note, format!("live symbol: {}", name.display()));
                if !paths.parent.contains_key(&section) {
                    message = message.note("is a GC root".to_owned());
                }
                while let Some(&parent) = paths.parent.get(&section) {
                    let Some(input) = self.request.files.get(parent.0) else {
                        break;
                    };
                    let Some(source) = input.object().and_then(|object| object.section(parent.1))
                    else {
                        break;
                    };
                    message = message.note(format!(
                        "kept alive by {}:({})",
                        input.display(),
                        String::from_utf8_lossy(&source.name)
                    ));
                    section = parent;
                }
                message
            } else {
                Diagnostic::new(
                    Severity::Note,
                    format!("symbol {} is removed by --gc-sections", name.display()),
                )
            };
            reasons.push(message.order(u64::from(id.as_u32())));
        }
        reasons
    }

    /// Keeps what a kept section needs.
    fn visit(&mut self, section: Section) {
        for follower in self.followers.remove(&section).unwrap_or_default() {
            match follower {
                Follower::Section(section) => self.section(section),
                Follower::Frame(at) => self.frame(at),
            }
        }
        let (file, number) = section;
        let key = (u32::try_from(file).unwrap_or(u32::MAX), number);
        if let Some(&(file, record)) = self.request.hybrid.entries.get(&key) {
            self.record(file, record);
        }
        if matches!(self.class(section), Some(Class::Discard)) {
            return;
        }
        let Some(parsed) = self.request.files.get(file).and_then(CoffInput::object) else {
            return;
        };
        if let Some(input) = parsed.section(number) {
            for (_, _, record) in relocations(parsed, input) {
                self.record(file, record);
            }
        }
    }

    /// Keeps the debugging information of each object that has anything in
    /// the image, and what it refers to of other debugging information.
    fn debug(&mut self) {
        let mut pending = Vec::new();
        for (file, classes) in self.classes.iter().enumerate() {
            let of = |wanted: bool| {
                classes.iter().enumerate().filter(move |(_, class)| {
                    class.is_some_and(|class| (class == Class::Debug) == wanted)
                })
            };
            let numbered = |at: usize| u32::try_from(at).unwrap_or(u32::MAX).saturating_add(1);
            if of(false).any(|(at, _)| self.is_live(file, numbered(at))) {
                pending.extend(of(true).map(|(at, _)| (file, numbered(at))));
            }
        }
        while let Some(section) = pending.pop() {
            let Some(live) = self.live_mut(section) else {
                continue;
            };
            if std::mem::replace(live, true) {
                continue;
            }
            let (file, number) = section;
            let Some(parsed) = self.request.files.get(file).and_then(CoffInput::object) else {
                continue;
            };
            let Some(input) = parsed.section(number) else {
                continue;
            };
            for (_, _, record) in relocations(parsed, input) {
                if let Some(target) = self.target(file, record)
                    && self.class(target) == Some(Class::Debug)
                {
                    pending.push(target);
                }
            }
        }
    }
}

/// Reads the entries of an `.eh_frame` section that describe code, with the
/// symbol record of the code of each. `None` if the section holds anything
/// else, or something this does not understand.
pub(super) fn read_frames(
    section: Section,
    data: &[u8],
    relocs: &[(u32, u16, u32)],
) -> Option<Vec<(Frame, u32)>> {
    let word = |at: usize| {
        data.get(at..)
            .and_then(<[u8]>::first_chunk::<4>)
            .map(|bytes| u32::from_le_bytes(*bytes))
    };
    let mut relocs: Vec<(u32, u32)> = relocs.iter().map(|&(at, _, record)| (at, record)).collect();
    relocs.sort_by_key(|&(at, _)| at);
    let within = |from: u32, to: u32| {
        let start = relocs.partition_point(|&(at, _)| at < from);
        let end = relocs.partition_point(|&(at, _)| at < to);
        relocs.get(start..end).unwrap_or_default()
    };
    let mut commons: HashMap<u32, ((u32, u32), Vec<u32>)> = HashMap::default();
    let mut frames = Vec::new();
    let mut at = 0u32;
    while (at as usize) < data.len() {
        let length = word(at as usize)?;
        // The end marker, which only the runtime's last object has, and the
        // 64-bit format.
        if length < 4 || length == u32::MAX {
            return None;
        }
        let id_at = at.checked_add(4)?;
        let end = id_at.checked_add(length)?;
        if end as usize > data.len() {
            return None;
        }
        let id = word(id_at as usize)?;
        let list = within(at, end);
        if id == 0 {
            let records = list.iter().map(|&(_, record)| record).collect();
            commons.insert(at, ((id_at, end), records));
        } else {
            let (common, common_records) = commons.get(&id_at.checked_sub(id)?)?;
            let pc = id_at.checked_add(4)?;
            let &(first, code) = list.first()?;
            if first != pc || end.checked_sub(pc)? < 8 {
                return None;
            }
            // Clang on i386 gives some fields two relocations, the second
            // for the difference: all refer to what the field does.
            let records = list
                .iter()
                .map(|&(_, record)| record)
                .chain(common_records.iter().copied())
                .collect();
            frames.push((
                Frame {
                    section,
                    pc,
                    end,
                    common: *common,
                    records,
                },
                code,
            ));
        }
        at = end;
    }
    Some(frames)
}

/// Drops the sections `outcome` lists, and reports each if `print`
/// (`--print-gc-sections`).
pub fn sweep(
    files: &mut [CoffInput<'_>],
    outcome: &Outcome,
    print: bool,
    diagnostics: &dyn DiagnosticSink,
) {
    for reason in &outcome.reasons {
        diagnostics.emit(reason.clone());
    }
    for &(file, number) in &outcome.dead {
        let Some(input) = files.get_mut(file) else {
            continue;
        };
        let mut message = None;
        if let Some(section) = section_mut(input, number) {
            section.live = false;
            if print && section.size > 0 && section.kind == SectionKind::Regular {
                message = Some(String::from_utf8_lossy(&section.name).into_owned());
            }
        }
        if let Some(name) = message {
            diagnostics.emit(
                Diagnostic::new(
                    Severity::Note,
                    format!(
                        "removing unused section '{name}' in file '{}'",
                        input.display()
                    ),
                )
                .order(input.position.raw()),
            );
        }
    }
    neutralize(files, &outcome.edits);
}

/// Makes the unwinder not see the given entries of `.eh_frame` sections.
pub(super) fn neutralize(files: &mut [CoffInput<'_>], edits: &[Edit]) {
    for edit in edits {
        let (file, number) = edit.section;
        let Some(parsed) = files.get(file).and_then(CoffInput::object) else {
            continue;
        };
        let Some(section) = parsed.section(number) else {
            continue;
        };
        // An entry whose address field is 0 is how the unwinder knows the
        // function is not there.
        // GC visits entries in section order. ICF sorts its entries after
        // grouping them by section. Input relocations may be unordered.
        let is_dead = |at: u32| {
            let index = edit.dead.partition_point(|&(_, end)| end <= at);
            edit.dead.get(index).is_some_and(|&(pc, _)| pc <= at)
        };
        let mut data = section.data.to_vec();
        let mut kept = Vec::new();
        for (offset, r_type, target) in relocations(parsed, section) {
            if !is_dead(offset) {
                kept.push(SynthReloc {
                    offset,
                    r_type,
                    target,
                });
            }
        }
        for &(pc, end) in &edit.dead {
            let wide = parsed.machine() != super::read::consts::IMAGE_FILE_MACHINE_I386;
            // The address, its size and the rest are not read past the
            // address: on a 64-bit machine it may be 8 bytes.
            let len = if wide { 8 } else { 4 };
            let end = pc.saturating_add(len).min(end) as usize;
            if let Some(field) = data.get_mut(pc as usize..end) {
                field.fill(0);
            }
        }
        if let Some(section) = files
            .get_mut(file)
            .and_then(|input| section_mut(input, number))
        {
            section.data = Cow::Owned(data);
            section.relocs = kept;
            section.synthetic = true;
        }
    }
}

pub(super) fn section_mut<'s, 'a>(
    input: &'s mut CoffInput<'a>,
    number: u32,
) -> Option<&'s mut InputSection<'a>> {
    input
        .parsed
        .as_mut()?
        .sections
        .get_mut(number.checked_sub(1)? as usize)
}

/// The names of the structures the image's header points at.
#[must_use]
pub fn structures(names: super::machine::Names) -> [Vec<u8>; 2] {
    [&b"_tls_used"[..], b"_load_config_used"].map(|name| names.decorate(name))
}

/// Whether any of `names` has a definition.
#[must_use]
pub fn is_any_defined(request: &Request<'_, '_>, names: &[(Vec<u8>, bool)]) -> bool {
    names.iter().any(|(name, native)| {
        let id = request.symbols.lookup(&hybrid::symbol(name, *native));
        let mut hops = 0u32;
        let mut next = id;
        while let Some(id) = next.filter(|_| hops < 16) {
            let kind = request.symbols.definition_kind(id);
            if matches!(kind, DefinitionKind::Regular | DefinitionKind::Common) {
                return true;
            }
            hops = hops.saturating_add(1);
            next = request.aliases.get(&id).copied();
        }
        false
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_read_with_their_common_entry() {
        // A common entry with a personality, and two frames.
        let mut data = Vec::new();
        for (length, id) in [(12u32, 0u32), (12, 20), (12, 36)] {
            data.extend_from_slice(&length.to_le_bytes());
            data.extend_from_slice(&id.to_le_bytes());
            data.extend_from_slice(&[1; 8]);
        }
        let relocs = [(10, 6, 7), (24, 6, 1), (40, 6, 2), (47, 6, 3)];
        let frames = read_frames((0, 1), &data, &relocs).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!((frames[0].0.pc, frames[0].0.end), (24, 32));
        assert_eq!(frames[0].1, 1);
        assert_eq!(frames[0].0.records, [1, 7]);
        assert_eq!(frames[1].0.records, [2, 3, 7]);
        // The end marker, a cut entry, a frame of no common entry, and one
        // whose code has no relocation.
        data.extend_from_slice(&[0; 4]);
        assert!(read_frames((0, 1), &data, &relocs).is_none());
        assert!(read_frames((0, 1), &data[..40], &relocs).is_none());
        assert!(read_frames((0, 1), &data[16..48], &relocs).is_none());
        assert!(read_frames((0, 1), &data[..48], &relocs[..2]).is_none());
        assert_eq!(read_frames((0, 1), &[], &[]).unwrap().len(), 0);
    }

    #[test]
    fn names_that_need_no_reference() {
        for name in [
            &b".ctors"[..],
            b".ctors.65535",
            b".CRT$XCU",
            b".tls$",
            b".tls",
            b".idata$5",
            b".rsrc$01",
        ] {
            assert!(is_found_by_place(name), "{name:?}");
        }
        for name in [&b".text$f"[..], b".rdata$T", b".data.x", b".tlsx"] {
            assert!(!is_found_by_place(name), "{name:?}");
        }
        assert!(is_part(b".text$f", b".text"));
        assert!(!is_part(b".textual", b".text"));
    }
}
