//! Address assignment under a linker script.
//!
//! The engine walks the statement list as GNU `ld`'s `lang_size_sections`
//! and `lang_do_assignments` do, with absolute addresses (`.` includes the
//! image base), until no address, size or symbol changes. The walk after
//! that is the final one: it alone reports errors, since an early walk sees
//! forward references that have no value yet.
//!
//! What PE adds to the language's rules:
//!
//! - a section without an explicit address starts at a multiple of the
//!   section alignment, because the loader maps nothing else (GNU `ld`
//!   packs it after the previous one, giving an image Windows refuses);
//! - a section must lie above the headers, at a multiple of the section
//!   alignment, and overlap no other one;
//! - a section that ends up empty is not written, and moves nothing.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use hashbrown::HashMap;

use super::place::{self, Entry, Member, Placement};
use super::{Outcome, ScriptInput, option_symbol};
use crate::coff::inputs::CoffInput;
use crate::coff::layout::{
    self, Chunk, Layout, LayoutInput, Marker, OutSection, Piece, align_up32, align_up64,
};
use crate::coff::object::GlobalKind;
use crate::coff::read::consts::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
    IMAGE_SCN_MEM_DISCARDABLE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
};
use crate::coff::reloc;
use crate::elf::script_layout::plan::{Item, OutputStmt, Statement};
use crate::error::{Error, Result};
use crate::script::{
    AssignKind, Assignment, EvalContext, EvalError, Expr, Fill, OutputSectionType, Span, Value,
    ValueSection, eval, eval_absolute, eval_dot_assignment, eval_symbol_assignment, fill_pattern,
};
use crate::symbols::{DefinitionKind, SymbolFlags, SymbolName};

/// Walks before the engine gives up on the addresses settling.
const MAX_PASSES: u32 = 24;

/// No output statement.
const NONE: u32 = u32::MAX;

/// An output section in the current walk.
#[derive(Clone, Debug, Default)]
struct Out {
    vma: u64,
    size: u64,
    align: u64,
    /// Whether anything but uninitialized data went in.
    contents: bool,
    chunks: Vec<Chunk>,
}

struct Engine<'e, 'f, 'a> {
    input: &'e LayoutInput<'e, 'f>,
    context: &'e ScriptInput<'e, 'a>,
    placed: &'e Placement,
    by_name: HashMap<&'e [u8], u32, foldhash::fast::FixedState>,
    outs: Vec<Out>,
    /// `(output, offset)` of each input section, by file and section.
    positions: Vec<Vec<(u32, u32)>>,
    commons: Vec<(u32, u32)>,
    markers: Vec<(Marker, u32, u32)>,
    generated: Vec<(u32, u32)>,
    /// The symbols the script has assigned: the value, and the walk that
    /// assigned it. In name order.
    symbols: BTreeMap<&'e [u8], (Value<u32>, u32)>,
    dot: u64,
    current: Option<u32>,
    /// The statement being walked, for `NEXT_SECTION`.
    statement: usize,
    pass: u32,
    final_pass: bool,
    /// Sections the previous walk found non-empty.
    count: usize,
    errors: Vec<Error>,
}

fn hasher() -> foldhash::fast::FixedState {
    foldhash::fast::FixedState::with_seed(0x7065_6c79)
}

fn to_u32(value: u64) -> Result<u32> {
    u32::try_from(value).map_err(|_| Error::Limit("image larger than 4 GiB".into()))
}

/// Lays out the image as the script says.
///
/// # Errors
///
/// [`Error::Limit`] if the image does not fit in 32 bits. What is wrong
/// with the script itself is left in [`Outcome::errors`], because the link
/// driver lays out several times and only the last one counts.
pub fn layout(input: &LayoutInput<'_, '_>, context: &ScriptInput<'_, '_>) -> Result<Layout> {
    let placed = place::place(input, context);
    let mut by_name = HashMap::with_hasher(hasher());
    for statement in &placed.statements {
        if let Statement::Output(index) = statement
            && let Some(output) = placed.outputs.get(*index as usize)
        {
            by_name.entry(output.name.as_slice()).or_insert(*index);
        }
    }
    let mut engine = Engine {
        input,
        context,
        placed: &placed,
        by_name,
        outs: vec![Out::default(); placed.outputs.len()],
        positions: input
            .files
            .iter()
            .map(|file| vec![(NONE, 0); file.object().map_or(0, |parsed| parsed.sections.len())])
            .collect(),
        commons: vec![(NONE, 0); input.commons.len()],
        markers: Vec::new(),
        generated: vec![(NONE, 0); placed.generated.len()],
        symbols: BTreeMap::new(),
        dot: 0,
        current: None,
        statement: 0,
        pass: 0,
        final_pass: false,
        count: placed.outputs.len(),
        errors: Vec::new(),
    };
    let mut last = Vec::new();
    let mut settled = false;
    for _ in 0..MAX_PASSES {
        engine.walk();
        let now = engine.snapshot();
        if now == last {
            settled = true;
            break;
        }
        last = now;
    }
    engine.final_pass = true;
    engine.walk();
    if !settled {
        engine.errors.push(Error::Option(
            "the addresses of the linker script do not settle: one depends on itself".into(),
        ));
    }
    engine.finish()
}

impl<'e> Engine<'e, '_, '_> {
    fn walk(&mut self) {
        self.pass = self.pass.saturating_add(1);
        self.dot = 0;
        self.current = None;
        self.markers.clear();
        let placed = self.placed;
        for (at, statement) in placed.statements.iter().enumerate() {
            match statement {
                Statement::Assign { assignment, span } => self.assign(assignment, *span),
                Statement::Assert { assert, span } => {
                    self.assert(&assert.expr, &assert.message, *span);
                }
                Statement::Output(index) => {
                    self.statement = at.saturating_add(1);
                    if let Some(output) = placed.outputs.get(*index as usize)
                        && !output.is_discard()
                    {
                        self.output(*index, output);
                    }
                }
            }
        }
        self.count = self.outs.iter().filter(|out| out.size > 0).count();
    }

    /// What must stop changing: addresses, sizes and symbol values.
    fn snapshot(&self) -> Vec<(u64, u64)> {
        self.outs
            .iter()
            .map(|out| (out.vma, out.size))
            .chain(
                self.symbols
                    .values()
                    .map(|(value, _)| (value.resolve(self), 0)),
            )
            .collect()
    }

    fn error(&mut self, span: Span, message: impl Into<String>) {
        if self.final_pass {
            // An orphan's statement has no place in a script.
            let error = if span.line == 0 {
                Error::Option(message.into())
            } else {
                self.context.script.error_at(span, message)
            };
            self.errors.push(error);
        }
    }

    fn assign(&mut self, assignment: &'e Assignment, span: Span) {
        if assignment.is_dot() {
            match eval_dot_assignment(assignment, self) {
                Ok(dot) => self.dot = dot,
                Err(error) => self.error(span, error.to_string()),
            }
            return;
        }
        let provide = matches!(
            assignment.kind,
            AssignKind::Provide | AssignKind::ProvideHidden
        );
        if provide && !self.needed(&assignment.target) {
            return;
        }
        match eval_symbol_assignment(assignment, self) {
            Ok(value) => {
                self.symbols
                    .insert(assignment.target.as_slice(), (value, self.pass));
            }
            Err(error) => self.error(span, error.to_string()),
        }
    }

    /// Whether a `PROVIDE` of `name` applies: something refers to it and no
    /// input defines it.
    fn needed(&self, name: &[u8]) -> bool {
        let symbols = self.context.symbols;
        symbols.lookup(&SymbolName::new(name)).is_some_and(|id| {
            symbols
                .flags(id)
                .intersects(SymbolFlags::REFERENCED | SymbolFlags::WEAK_REFERENCED)
                && !matches!(
                    symbols.definition_kind(id),
                    DefinitionKind::Regular | DefinitionKind::Common
                )
        })
    }

    fn assert(&mut self, expr: &Expr, message: &[u8], span: Span) {
        match eval_absolute(expr, self) {
            Ok(0) => self.error(span, String::from_utf8_lossy(message).into_owned()),
            Ok(_) => {}
            Err(error) => self.error(span, error.to_string()),
        }
    }

    fn evaluate(&mut self, expr: &Expr, span: Span) -> Option<u64> {
        match eval_absolute(expr, self) {
            Ok(value) => Some(value),
            Err(error) => {
                self.error(span, error.to_string());
                None
            }
        }
    }

    fn pattern(&mut self, fill: &Fill, span: Span) -> Option<Vec<u8>> {
        match fill_pattern(fill, self) {
            Ok(pattern) => (!pattern.is_empty()).then_some(pattern),
            Err(error) => {
                self.error(span, error.to_string());
                None
            }
        }
    }

    /// The offset of `.` in the section being filled, capped at 4 GiB; the
    /// section's size is checked when the image is put together.
    fn offset(&self, vma: u64) -> u32 {
        u32::try_from(self.dot.wrapping_sub(vma)).unwrap_or(u32::MAX)
    }

    fn output(&mut self, index: u32, output: &'e OutputStmt) {
        let before = self.dot;
        let span = output.span;
        let section_alignment = u64::from(self.input.options.section_alignment);
        let option = self
            .context
            .link
            .section_starts
            .iter()
            .rev()
            .find(|(name, _)| name.as_bytes() == output.name)
            .map(|&(_, address)| address);
        self.current = None;
        let start = match (option, &output.address) {
            (Some(address), _) => address,
            (None, Some(expr)) => self.evaluate(expr, span).unwrap_or(self.dot),
            (None, None) => align_up64(self.dot, section_alignment),
        };
        let align = output
            .align
            .as_ref()
            .and_then(|expr| self.evaluate(expr, span))
            .unwrap_or(1);
        let subalign = output
            .subalign
            .as_ref()
            .and_then(|expr| self.evaluate(expr, span))
            .and_then(|value| u32::try_from(value).ok());
        let vma = crate::script::align_up(start, align);
        self.dot = vma;
        self.current = Some(index);
        let mut out = Out {
            vma,
            size: 0,
            align: align.max(1),
            contents: false,
            chunks: Vec::new(),
        };
        // `.` is read through the section's address while it is filled.
        if let Some(slot) = self.outs.get_mut(index as usize) {
            slot.vma = vma;
        }
        let mut fill = output
            .fill
            .as_ref()
            .and_then(|fill| self.pattern(fill, span));
        let placed = self.placed;
        let entries = placed
            .entries
            .get(index as usize)
            .map_or(&[][..], Vec::as_slice);
        let mut entries = entries.iter().peekable();
        for item in &output.items {
            match item {
                Item::Input { index: sub, .. } => {
                    while let Some(entry) = entries.next_if(|entry| entry.sub == *sub) {
                        self.member(index, entry, subalign, fill.as_deref(), &mut out);
                    }
                }
                Item::Assign { assignment, span } => {
                    let from = self.dot;
                    self.assign(assignment, *span);
                    pad(&mut out, from, self.dot, fill.as_deref());
                }
                Item::Data { size, expr, span } => {
                    let value = match eval(expr, self) {
                        Ok(value) => value.resolve(self),
                        Err(error) => {
                            self.error(*span, error.to_string());
                            0
                        }
                    };
                    let width = usize::try_from(size.bytes()).unwrap_or(8).min(8);
                    let bytes = value
                        .to_le_bytes()
                        .get(..width)
                        .unwrap_or_default()
                        .to_vec();
                    self.bytes(&mut out, bytes);
                }
                Item::Asciz(text) => {
                    let mut bytes = text.clone();
                    bytes.push(0);
                    self.bytes(&mut out, bytes);
                }
                Item::LinkerVersion => {
                    let mut bytes = format!("qld {}", env!("CARGO_PKG_VERSION")).into_bytes();
                    bytes.push(0);
                    self.bytes(&mut out, bytes);
                }
                Item::Fill(pattern) => fill = self.pattern(pattern, span),
                Item::Assert { assert, span } => {
                    self.assert(&assert.expr, &assert.message, *span);
                }
            }
        }
        for entry in entries {
            self.member(index, entry, subalign, fill.as_deref(), &mut out);
        }
        self.current = None;
        out.size = self.dot.wrapping_sub(vma);
        if out.size == 0 {
            self.dot = before;
        }
        if let Some(slot) = self.outs.get_mut(index as usize) {
            *slot = out;
        }
    }

    /// Appends generated bytes at `.`.
    fn bytes(&mut self, out: &mut Out, bytes: Vec<u8>) {
        let size = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        out.chunks.push(Chunk {
            offset: self.offset(out.vma),
            size,
            piece: Piece::Fill(bytes),
        });
        out.contents = true;
        self.dot = self.dot.wrapping_add(u64::from(size));
    }

    /// Appends one contribution at `.`.
    fn member(
        &mut self,
        index: u32,
        entry: &Entry,
        subalign: Option<u32>,
        fill: Option<&[u8]>,
        out: &mut Out,
    ) {
        let align = subalign.unwrap_or(entry.align).max(1);
        let from = self.dot;
        if let (Some(padding), Member::Input { file, section }) =
            (self.input.function_pad, entry.member)
            && let Some(section) = self
                .input
                .files
                .get(file as usize)
                .and_then(CoffInput::object)
                .and_then(|parsed| parsed.section(section))
        {
            let padding = padding.before(file, section);
            self.dot = self.dot.wrapping_add(u64::from(padding));
        }
        // The section starts at a page, so aligning the address aligns the
        // offset.
        self.dot = crate::script::align_up(self.dot, u64::from(align));
        pad(out, from, self.dot, fill);
        out.align = out.align.max(u64::from(align));
        let offset = self.offset(out.vma);
        let piece = match entry.member {
            Member::Input { file, section } => {
                let at = section.wrapping_sub(1) as usize;
                if let Some(slot) = self
                    .positions
                    .get_mut(file as usize)
                    .and_then(|list| list.get_mut(at))
                {
                    *slot = (index, offset);
                }
                out.contents |= entry.size > 0
                    && self
                        .input
                        .files
                        .get(file as usize)
                        .and_then(CoffInput::object)
                        .and_then(|parsed| parsed.section(section))
                        .is_some_and(|section| {
                            section.header.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0
                        });
                Piece::Input { file, section }
            }
            Member::Common(number) => {
                if let Some(slot) = self.commons.get_mut(number as usize) {
                    *slot = (index, offset);
                }
                Piece::Zero
            }
            Member::Generated(number) => {
                out.contents = true;
                if let Some(slot) = self.generated.get_mut(number as usize) {
                    *slot = (index, offset);
                }
                match self.placed.generated.get(number as usize) {
                    Some(made) => match made.marker {
                        Some(marker) => {
                            self.markers.push((marker, index, offset));
                            Piece::Zero
                        }
                        None => Piece::Generated(made.name.clone()),
                    },
                    None => Piece::Zero,
                }
            }
        };
        out.chunks.push(Chunk {
            offset,
            size: entry.size,
            piece,
        });
        self.dot = self.dot.wrapping_add(u64::from(entry.size));
        if let Member::Input { file, section } = entry.member {
            let size = self.input.thunks.block_size(file, section);
            if size > 0 {
                let from = self.dot;
                self.dot = align_up64(from, 4);
                pad(out, from, self.dot, fill);
                out.chunks.push(Chunk {
                    offset: self.offset(out.vma),
                    size,
                    piece: Piece::Thunks { file, section },
                });
                self.dot = self.dot.wrapping_add(u64::from(size));
            }
        }
    }

    /// The value of a symbol an input defines.
    fn input_symbol(&self, name: &[u8]) -> Option<Value<u32>> {
        let symbols = self.context.symbols;
        let id = symbols.lookup(&SymbolName::new(name))?;
        let definition = symbols.definition(id);
        if definition.kind == DefinitionKind::Common {
            let at = self
                .input
                .commons
                .iter()
                .position(|common| common.symbol == id)?;
            let &(output, offset) = self.commons.get(at)?;
            return (output != NONE).then(|| Value::relative(output, u64::from(offset)));
        }
        if definition.kind != DefinitionKind::Regular
            || !self.context.resolution.is_live(definition.file)
        {
            return None;
        }
        let file = definition.file.index();
        let parsed = self.input.files.get(file)?.object()?;
        let global = parsed.globals.get(definition.index as usize)?;
        match global.kind {
            GlobalKind::Defined { section, value } => {
                let folded = parsed.section(section).and_then(|input| input.folded);
                let (file, section) = folded.unwrap_or((file, section));
                let at = section.checked_sub(1)? as usize;
                let &(output, offset) = self.positions.get(file)?.get(at)?;
                (output != NONE).then(|| {
                    Value::relative(output, u64::from(offset).wrapping_add(u64::from(value)))
                })
            }
            GlobalKind::Absolute(value) => Some(Value::absolute(u64::from(value))),
            _ => None,
        }
    }

    /// The output section a name means in an expression.
    fn section(&self, name: &[u8]) -> Option<u32> {
        if name == b"NEXT_SECTION" {
            return self
                .placed
                .statements
                .get(self.statement..)?
                .iter()
                .find_map(|statement| match statement {
                    Statement::Output(index)
                        if self
                            .outs
                            .get(*index as usize)
                            .is_some_and(|out| out.size > 0) =>
                    {
                        Some(*index)
                    }
                    _ => None,
                });
        }
        self.by_name.get(name).copied()
    }

    /// Turns the final walk into the image's layout.
    fn finish(mut self) -> Result<Layout> {
        let options = self.input.options;
        let base = options.effective_image_base();
        let section_alignment = options.section_alignment;
        let file_alignment = u64::from(options.file_alignment);
        let mut warnings = Vec::new();
        for (message, is_error) in &self.placed.reports {
            if *is_error {
                self.errors.push(Error::Option(message.clone()));
            } else {
                warnings.push(message.clone());
            }
        }

        // The section table is in address order.
        let mut order: Vec<u32> = self
            .placed
            .statements
            .iter()
            .filter_map(|statement| match statement {
                Statement::Output(index) => Some(*index),
                _ => None,
            })
            .filter(|&index| {
                self.outs
                    .get(index as usize)
                    .is_some_and(|out| out.size > 0)
            })
            .collect();
        let vma = |index: u32| self.outs.get(index as usize).map_or(0, |out| out.vma);
        order.sort_by_key(|&index| vma(index));
        let header_size = u64::try_from(crate::coff::write::header_size(
            order.len(),
            options.target(),
        ))
        .map_err(|_| Error::Limit("too many output sections".into()))?;
        let size_of_headers = to_u32(align_up64(header_size, file_alignment))?;

        let mut remap = vec![NONE; self.outs.len()];
        let mut sections: Vec<OutSection> = Vec::with_capacity(order.len());
        let mut file_offset = u64::from(size_of_headers);
        let mut next = align_up32(size_of_headers, section_alignment);
        let mut previous: Option<Vec<u8>> = None;
        let mut problems: Vec<(Span, String)> = Vec::new();
        for &index in &order {
            let (Some(out), Some(stmt)) = (
                self.outs.get_mut(index as usize),
                self.placed.outputs.get(index as usize),
            ) else {
                continue;
            };
            let name = String::from_utf8_lossy(&stmt.name).into_owned();
            let virtual_size = to_u32(out.size)?;
            let mut problem = |text: String| problems.push((stmt.span, text));
            let rva = match out.vma.checked_sub(base).map(u32::try_from) {
                Some(Ok(rva)) => rva,
                _ => {
                    problem(format!(
                        "section `{name}' is at {:#x}, outside the image at {base:#x}; \
                         addresses in a PE script include `__image_base__'",
                        out.vma
                    ));
                    next
                }
            };
            if align_up32(rva, section_alignment) != rva {
                problem(format!(
                    "section `{name}' is at {:#x}, which is not a multiple of the section \
                     alignment ({section_alignment:#x})",
                    out.vma
                ));
            } else if rva < next {
                problem(match &previous {
                    Some(previous) => format!(
                        "section `{name}' at {:#x} overlaps section `{}'",
                        out.vma,
                        String::from_utf8_lossy(previous)
                    ),
                    None => format!("section `{name}' at {:#x} overlaps the headers", out.vma),
                });
            } else if rva > next {
                warnings.push(format!(
                    "there is a gap of {:#x} bytes before section `{name}'; Windows loads only \
                     images whose sections follow each other",
                    rva.wrapping_sub(next)
                ));
            }
            next = rva
                .checked_add(virtual_size)
                .and_then(|end| {
                    let up = align_up32(end, section_alignment);
                    (up >= end && up.is_multiple_of(section_alignment.max(1))).then_some(up)
                })
                .ok_or_else(|| Error::Limit("image larger than 4 GiB".into()))?;
            let flags = self.placed.flags.get(index as usize).copied().unwrap_or(0);
            let mut section = OutSection {
                name: stmt.name.clone(),
                characteristics: characteristics(stmt, flags, out.contents),
                rva,
                virtual_size,
                raw_size: 0,
                file_offset: 0,
                chunks: std::mem::take(&mut out.chunks),
                align: u32::try_from(out.align).unwrap_or(1),
            };
            if !section.is_bss() {
                section.raw_size = to_u32(align_up64(u64::from(virtual_size), file_alignment))?;
                section.file_offset = u32::try_from(file_offset)
                    .map_err(|_| Error::Limit("output file too large".into()))?;
                file_offset = file_offset.saturating_add(u64::from(section.raw_size));
            }
            if let Some(slot) = remap.get_mut(index as usize) {
                *slot = u32::try_from(sections.len()).unwrap_or(NONE);
            }
            previous = Some(section.name.clone());
            sections.push(section);
        }
        for (span, message) in problems {
            self.error(span, message);
        }

        let image = |index: u32| remap.get(index as usize).copied().unwrap_or(NONE);
        let symbols = self
            .symbols
            .iter()
            .filter(|(_, (_, pass))| *pass == self.pass)
            .map(|(name, (value, _))| {
                let number = value.resolve(&self);
                let address = value.from_dot || matches!(value.section, ValueSection::Relative(_));
                let rva = number.checked_sub(base).map(u32::try_from);
                let value = match rva {
                    Some(Ok(rva)) if address => reloc::Value::Address {
                        rva,
                        section: match value.section {
                            ValueSection::Relative(index) if image(index) != NONE => image(index),
                            _ => containing(&sections, rva),
                        },
                    },
                    _ => reloc::Value::Absolute(number),
                };
                (name.to_vec(), value)
            })
            .collect();

        let mut outputs: Vec<Vec<u32>> = Vec::with_capacity(self.positions.len());
        let mut rvas: Vec<Vec<u32>> = Vec::with_capacity(self.positions.len());
        for list in &self.positions {
            let mut file_outputs = Vec::with_capacity(list.len());
            let mut file_rvas = Vec::with_capacity(list.len());
            for &(output, offset) in list {
                let at = image(output);
                file_rvas.push(match sections.get(at as usize) {
                    Some(section) => section.rva.wrapping_add(offset),
                    // An empty section in an output that is not written.
                    None => self
                        .outs
                        .get(output as usize)
                        .and_then(|out| u32::try_from(out.vma.wrapping_sub(base)).ok())
                        .unwrap_or(0),
                });
                file_outputs.push(at);
            }
            outputs.push(file_outputs);
            rvas.push(file_rvas);
        }
        let collected = self.input.files.iter().enumerate().flat_map(|(at, file)| {
            let sections = file.object().map_or(&[][..], |parsed| &parsed.sections);
            let at = u32::try_from(at).unwrap_or(u32::MAX);
            sections
                .iter()
                .filter(|section| !section.live)
                .map(move |section| (at, section.number))
        });
        for (file, section) in self.placed.discarded.iter().copied().chain(collected) {
            if let Some(slot) = outputs
                .get_mut(file as usize)
                .and_then(|list| list.get_mut(section.wrapping_sub(1) as usize))
            {
                *slot = layout::DISCARDED;
            }
        }
        let place = |&(output, offset): &(u32, u32)| (image(output), offset);
        let mut thunk_rvas = BTreeMap::new();
        for section in &sections {
            for chunk in &section.chunks {
                if let Piece::Thunks {
                    file,
                    section: number,
                } = chunk.piece
                {
                    thunk_rvas.insert((file, number), section.rva.wrapping_add(chunk.offset));
                }
            }
        }
        let mut markers: Vec<(Marker, u32, u32)> = self
            .markers
            .iter()
            .map(|&(marker, output, offset)| (marker, image(output), offset))
            .filter(|&(_, section, _)| section != NONE)
            .collect();
        markers.extend(import_address_table(self.input.files, &sections));
        Ok(Layout {
            size_of_image: next,
            size_of_headers,
            file_size: file_offset,
            rvas,
            outputs,
            native_markers: Vec::new(),
            native_tls: None,
            markers,
            commons: self.commons.iter().map(place).collect(),
            thunks: self.input.thunks.clone(),
            thunk_rvas,
            machine: options.target(),
            script: Some(Outcome {
                symbols,
                errors: std::mem::take(&mut self.errors),
                warnings,
            }),
            sections,
        })
    }
}

/// The last section starting at or before `rva`, or the first one: the
/// section a symbol outside every section is relative to.
fn containing(sections: &[OutSection], rva: u32) -> u32 {
    if sections.is_empty() {
        return NONE;
    }
    let after = sections.partition_point(|section| section.rva <= rva);
    u32::try_from(after.saturating_sub(1)).unwrap_or(NONE)
}

/// The bounds of the import address table: the `.idata$5` contributions,
/// when they are in one output section.
fn import_address_table(
    files: &[CoffInput<'_>],
    sections: &[OutSection],
) -> Vec<(Marker, u32, u32)> {
    let mut found: Option<(u32, u32, u32)> = None;
    for (index, section) in sections.iter().enumerate() {
        let index = u32::try_from(index).unwrap_or(NONE);
        let Some((start, end)) = layout::input_range(files, section, b".idata$5") else {
            continue;
        };
        if found.is_some() {
            return Vec::new();
        }
        found = Some((index, start, end));
    }
    found.map_or_else(Vec::new, |(section, start, end)| {
        vec![
            (Marker::IatStart, section, start),
            (Marker::IatEnd, section, end),
        ]
    })
}

/// Fills `out` from address `from` to `to` with a pattern, if there is one.
/// Without, the padding is what the image writer puts between sections.
fn pad(out: &mut Out, from: u64, to: u64, pattern: Option<&[u8]>) {
    let Some(size) = to
        .checked_sub(from)
        .and_then(|size| u32::try_from(size).ok())
    else {
        return;
    };
    let (Some(pattern), Ok(offset)) = (pattern, u32::try_from(from.wrapping_sub(out.vma))) else {
        return;
    };
    if size == 0 {
        return;
    }
    out.contents |= pattern.iter().any(|&byte| byte != 0);
    out.chunks.push(Chunk {
        offset,
        size,
        piece: Piece::Pattern(pattern.to_vec()),
    });
}

/// The `Characteristics` of an output section: GNU `ld` fixes them for the
/// names it knows, and otherwise takes the union of the inputs'.
fn characteristics(stmt: &OutputStmt, inputs: u32, contents: bool) -> u32 {
    let known = matches!(
        stmt.name.as_slice(),
        b".arch"
            | b".bss"
            | b".data"
            | b".edata"
            | b".eh_frame"
            | b".idata"
            | b".pdata"
            | b".rdata"
            | b".reloc"
            | b".rsrc"
            | b".text"
            | b".tls"
            | b".xdata"
    ) || layout::is_debug_section(&stmt.name);
    let mut flags;
    if known {
        flags = layout::characteristics_for(&stmt.name);
        if inputs & IMAGE_SCN_CNT_CODE != 0 {
            flags |= IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE;
        }
        if flags & IMAGE_SCN_CNT_CODE != 0 {
            flags |= inputs & IMAGE_SCN_CNT_INITIALIZED_DATA;
        }
        if contents && flags & IMAGE_SCN_CNT_CODE == 0 {
            flags |= IMAGE_SCN_CNT_INITIALIZED_DATA;
        }
    } else if inputs == 0 {
        // Only data or padding of the script's own.
        flags = if contents {
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ
        } else {
            IMAGE_SCN_CNT_UNINITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE
        };
    } else {
        flags = inputs & layout::ORPHAN_FLAGS;
        if contents && flags & IMAGE_SCN_CNT_CODE == 0 {
            flags |= IMAGE_SCN_CNT_INITIALIZED_DATA;
        }
    }
    if contents || flags & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_CNT_INITIALIZED_DATA) != 0 {
        flags &= !IMAGE_SCN_CNT_UNINITIALIZED_DATA;
    }
    match stmt.section_type {
        OutputSectionType::NoLoad => flags |= IMAGE_SCN_MEM_DISCARDABLE,
        OutputSectionType::ReadOnly => flags &= !IMAGE_SCN_MEM_WRITE,
        _ => {}
    }
    flags
}

impl EvalContext for Engine<'_, '_, '_> {
    type Section = u32;

    fn section_vma(&self, section: u32) -> u64 {
        self.outs.get(section as usize).map_or(0, |out| out.vma)
    }

    fn current_section(&self) -> Option<u32> {
        self.current
    }

    fn dot(&self) -> Result<u64, EvalError> {
        Ok(self.dot)
    }

    fn sane_expr(&self) -> bool {
        self.context.script.sane_expr
    }

    fn symbol(&mut self, name: &[u8]) -> Result<Value<u32>, EvalError> {
        if let Some(&(value, _)) = self.symbols.get(name) {
            return Ok(value);
        }
        if let Some(value) = option_symbol(self.input.options, name) {
            return Ok(Value::absolute(value));
        }
        match self.input_symbol(name) {
            Some(value) => Ok(value),
            // An early walk may be ahead of the assignment.
            None if !self.final_pass => Ok(Value::absolute(0)),
            None => Err(EvalError::UndefinedSymbol(name.to_vec())),
        }
    }

    fn is_defined(&mut self, name: &[u8]) -> bool {
        if let Some(&(_, pass)) = self.symbols.get(name)
            && pass == self.pass
        {
            return true;
        }
        let symbols = self.context.symbols;
        super::is_option_symbol(name)
            || symbols.lookup(&SymbolName::new(name)).is_some_and(|id| {
                matches!(
                    symbols.definition_kind(id),
                    DefinitionKind::Regular | DefinitionKind::Common
                )
            })
    }

    fn section_addr(&mut self, name: &[u8]) -> Result<Value<u32>, EvalError> {
        self.section(name)
            .map(|index| Value::relative(index, 0))
            .ok_or_else(|| EvalError::UndefinedSection(name.to_vec()))
    }

    fn section_load_addr(&mut self, name: &[u8]) -> Result<u64, EvalError> {
        self.section(name)
            .map(|index| self.section_vma(index))
            .ok_or_else(|| EvalError::UndefinedSection(name.to_vec()))
    }

    fn section_size(&mut self, name: &[u8]) -> Result<u64, EvalError> {
        match self.section(name) {
            Some(index) => Ok(self.outs.get(index as usize).map_or(0, |out| out.size)),
            None if name == b"NEXT_SECTION" => Ok(0),
            None => Err(EvalError::UndefinedSection(name.to_vec())),
        }
    }

    fn section_alignment(&mut self, name: &[u8]) -> Result<u64, EvalError> {
        match self.section(name) {
            Some(index) => Ok(self
                .outs
                .get(index as usize)
                .map_or(1, |out| out.align.max(1))),
            None if name == b"NEXT_SECTION" => Ok(1),
            None => Err(EvalError::UndefinedSection(name.to_vec())),
        }
    }

    fn sizeof_headers(&mut self) -> Result<u64, EvalError> {
        let size = crate::coff::write::header_size(self.count, self.input.options.target());
        Ok(u64::try_from(size).unwrap_or(u64::MAX))
    }

    // The PE emulations of GNU ld have no page sizes: both constants are 0.
    fn max_page_size(&self) -> Result<u64, EvalError> {
        Ok(0)
    }

    fn common_page_size(&self) -> Result<u64, EvalError> {
        Ok(0)
    }

    fn segment_start(&mut self, name: &[u8], default: u64) -> u64 {
        let link = self.context.link;
        match name {
            b"text-segment" => link.text_segment,
            b"rodata-segment" => link.rodata_segment,
            b"ldata-segment" => link.ldata_segment,
            _ => None,
        }
        .unwrap_or(default)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stmt(name: &[u8], section_type: OutputSectionType) -> OutputStmt {
        let text = [name, b" : { *(.none) }"].concat();
        let text = [b"SECTIONS { ".as_slice(), &text, b" }"].concat();
        let script = crate::script::parse_script(
            &text,
            std::path::Path::new("t"),
            &mut crate::script::NoIncludes,
        )
        .unwrap();
        let mut builder = crate::elf::script_layout::plan::Builder::default();
        builder.add(&script).unwrap();
        let mut stmt = builder.finish().unwrap().outputs.remove(0);
        stmt.section_type = section_type;
        stmt
    }

    #[test]
    fn characteristics_follow_gnu_ld() {
        let normal = |name: &[u8], flags, contents| {
            characteristics(&stmt(name, OutputSectionType::Normal), flags, contents)
        };
        // `.data` with only uninitialized inputs is still written.
        assert_eq!(normal(b".data", 0xC000_0080, false), 0xC000_0040);
        assert_eq!(normal(b".bss", 0xC000_0080, false), 0xC000_0080);
        // `.bss` with data in it has to be written too.
        assert_eq!(normal(b".bss", 0xC000_00C0, true), 0xC000_0040);
        assert_eq!(normal(b".text", 0x6050_0020, true), 0x6000_0020);
        // Alignment bits of an input do not leak into the image.
        assert_eq!(normal(b".mine", 0xC030_0040, true), 0xC000_0040);
        assert_eq!(normal(b".gap", 0, false), 0xC000_0080);
        assert_eq!(
            characteristics(&stmt(b".n", OutputSectionType::NoLoad), 0xC000_0040, true),
            0xC200_0040
        );
        assert_eq!(
            characteristics(&stmt(b".r", OutputSectionType::ReadOnly), 0xC000_0040, true),
            0x4000_0040
        );
    }
}
