//! Which symbols the link assigns are absolute numbers, decided before the
//! relocation scan.
//!
//! `--defsym name=0x1234` and a script's `name = 0x1234;` define a number,
//! not an address: position-independent output does not relocate it, so a
//! 16-bit field can hold it in a PIE and a GOT entry for it needs no
//! dynamic relocation. Values are only known after layout, but the section
//! an expression's result belongs to follows from how its operands are
//! defined. [`mark`] evaluates every assignment for that section alone and
//! sets [`ABSOLUTE`] on the symbols that are certain to be absolute.
//!
//! What layout can still change is left unmarked: `.` outside output
//! sections becomes relative to the section around it, and an address or a
//! size may decide which branch a `?:` takes.
//! [`super::values::Addresses`] sets the flag from the final value.

#![deny(clippy::arithmetic_side_effects)]

use std::cell::Cell;

use hashbrown::HashMap;

use crate::args::LinkOptions;
use crate::script::{
    AssignKind, Assignment, EvalContext, EvalError, Expr, Value as ExprValue, ValueSection,
    eval_symbol_assignment,
};
use crate::symbols::{DefinitionKind, SymbolName, SymbolTable};

use super::defined::{ABSOLUTE, LinkerSymbols, Value, defsym_assignment, symbol_def};
use super::inputs::ElfInput;
use super::place::Placement;
use super::script_layout::engine::walk_expr;
use super::script_layout::plan::{Item, Statement};
use super::script_layout::{LayoutScript, SymbolDef};
use super::sections::Sections;

/// What is known of an assigned symbol's value before layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Known {
    value: ExprValue<u32>,
    /// The value itself (not its section) depends on layout.
    guessed: bool,
    /// The section depends on layout.
    unsure: bool,
}

/// An assignment, with the output section description it is in.
struct Assigned<'c> {
    target: &'c [u8],
    assignment: &'c Assignment,
    output: Option<u32>,
}

/// Evaluates expressions for the section their result belongs to.
struct Context<'c, 's, 'f, F: crate::elf::read::ElfFormat> {
    symbols: &'c SymbolTable<'s>,
    files: &'c [ElfInput<'f, F>],
    sections: &'c Sections,
    placement: &'c Placement<'f>,
    /// Definitions of the symbols the script reads, when there is a script.
    defs: Option<&'c [(Vec<u8>, SymbolDef)]>,
    sane_expr: bool,
    known: HashMap<&'c [u8], Known, foldhash::fast::FixedState>,
    current: Option<u32>,
    /// The expression read something only layout knows.
    guessed: Cell<bool>,
    /// The expression read a symbol whose section is not known.
    unsure: bool,
}

impl<F: crate::elf::read::ElfFormat> Context<'_, '_, '_, F> {
    fn definition(&self, name: &[u8]) -> SymbolDef {
        match self.defs {
            Some(defs) => defs
                .binary_search_by(|(n, _)| n.as_slice().cmp(name))
                .ok()
                .and_then(|at| defs.get(at))
                .map_or(SymbolDef::Undefined, |(_, def)| *def),
            None => self
                .symbols
                .lookup(&SymbolName::new(name))
                .map_or(SymbolDef::Undefined, |id| {
                    symbol_def(self.symbols, self.files, id)
                }),
        }
    }

    /// A value layout decides, 0 for now.
    fn guess(&self) -> u64 {
        self.guessed.set(true);
        0
    }

    fn classify(&mut self, assigned: &Assigned<'_>) -> Known {
        self.current = assigned.output;
        let known = self.evaluate(assigned.assignment);
        let mut branches = false;
        walk_expr(&assigned.assignment.expr, &mut |e| {
            branches |= matches!(e, Expr::Conditional(..));
        });
        if !known.guessed || !branches {
            return known;
        }
        // Layout may take another branch than this evaluation did: the
        // section is certain only when each gives the same one.
        let mut unsure = true;
        if assigned.assignment.op.binary().is_none() {
            let mut leaves = Vec::new();
            branch_values(&assigned.assignment.expr, &mut leaves);
            unsure = leaves.iter().any(|leaf| {
                let mut nested = false;
                walk_expr(leaf, &mut |e| nested |= matches!(e, Expr::Conditional(..)));
                let branch = Assignment {
                    expr: (*leaf).clone(),
                    ..assigned.assignment.clone()
                };
                let branch = self.evaluate(&branch);
                nested
                    || branch.unsure
                    || branch.value.section != known.value.section
                    || branch.value.from_dot != known.value.from_dot
            });
        }
        Known { unsure, ..known }
    }

    fn evaluate(&mut self, assignment: &Assignment) -> Known {
        self.guessed.set(false);
        self.unsure = false;
        match eval_symbol_assignment(assignment, self) {
            Ok(value) => Known {
                value,
                guessed: self.guessed.get(),
                unsure: self.unsure,
            },
            Err(_) => Known {
                value: ExprValue::absolute(0),
                guessed: true,
                unsure: true,
            },
        }
    }
}

/// The expressions a `?:` expression can give the value of: `expr` itself
/// when it is another one.
fn branch_values<'e>(expr: &'e Expr, out: &mut Vec<&'e Expr>) {
    match expr {
        Expr::Conditional(_, then, otherwise) => {
            branch_values(then, out);
            branch_values(otherwise, out);
        }
        _ => out.push(expr),
    }
}

impl<F: crate::elf::read::ElfFormat> EvalContext for Context<'_, '_, '_, F> {
    /// An output section, by its index in the placement.
    type Section = u32;

    fn section_vma(&self, _section: u32) -> u64 {
        self.guess()
    }

    fn current_section(&self) -> Option<u32> {
        self.current
    }

    fn dot(&self) -> Result<u64, EvalError> {
        Ok(self.guess())
    }

    fn sane_expr(&self) -> bool {
        self.sane_expr
    }

    fn symbol(&mut self, name: &[u8]) -> Result<ExprValue<u32>, EvalError> {
        if let Some(known) = self.known.get(name).copied() {
            if known.guessed {
                self.guess();
            }
            self.unsure |= known.unsure;
            return Ok(known.value);
        }
        Ok(match self.definition(name) {
            SymbolDef::Absolute(value) => ExprValue::absolute(value),
            SymbolDef::Undefined => ExprValue::absolute(0),
            SymbolDef::Section { file, section, .. } => {
                let output = self
                    .sections
                    .id(file, section)
                    .and_then(|id| self.placement.output_of(id));
                self.unsure |= output.is_none();
                ExprValue::relative(output.unwrap_or(u32::MAX), self.guess())
            }
            SymbolDef::Linker | SymbolDef::Other => {
                self.unsure = true;
                ExprValue::relative(u32::MAX, self.guess())
            }
        })
    }

    fn is_defined(&mut self, name: &[u8]) -> bool {
        if self.known.contains_key(name) {
            return true;
        }
        match self.defs {
            Some(_) => self.definition(name) != SymbolDef::Undefined,
            None => self
                .symbols
                .lookup(&SymbolName::new(name))
                .is_some_and(|id| {
                    matches!(
                        self.symbols.definition_kind(id),
                        DefinitionKind::Regular | DefinitionKind::Weak | DefinitionKind::Common
                    )
                }),
        }
    }

    fn section_addr(&mut self, name: &[u8]) -> Result<ExprValue<u32>, EvalError> {
        let output = self
            .placement
            .outputs
            .iter()
            .position(|o| o.name == name)
            .and_then(|o| u32::try_from(o).ok());
        self.unsure |= output.is_none();
        Ok(ExprValue::relative(
            output.unwrap_or(u32::MAX),
            self.guess(),
        ))
    }

    fn section_load_addr(&mut self, _name: &[u8]) -> Result<u64, EvalError> {
        Ok(self.guess())
    }

    fn section_size(&mut self, _name: &[u8]) -> Result<u64, EvalError> {
        Ok(self.guess())
    }

    fn section_alignment(&mut self, _name: &[u8]) -> Result<u64, EvalError> {
        // Not 0: expressions may divide by it.
        self.guess();
        Ok(1)
    }

    fn region_origin(&mut self, _name: &[u8]) -> Result<u64, EvalError> {
        Ok(self.guess())
    }

    fn region_length(&mut self, _name: &[u8]) -> Result<u64, EvalError> {
        Ok(self.guess())
    }

    fn sizeof_headers(&mut self) -> Result<u64, EvalError> {
        Ok(self.guess())
    }

    fn max_page_size(&self) -> Result<u64, EvalError> {
        self.guess();
        Ok(0x1000)
    }

    fn common_page_size(&self) -> Result<u64, EvalError> {
        self.guess();
        Ok(0x1000)
    }

    fn segment_start(&mut self, _name: &[u8], default: u64) -> u64 {
        self.guess();
        default
    }

    fn assertion_failed(&mut self, _message: &[u8]) -> Result<(), EvalError> {
        Ok(())
    }
}

/// Sets [`ABSOLUTE`] on the symbols of `linker` that `--defsym` or the
/// linker script `script` certainly give an absolute value.
pub fn mark<F: crate::elf::read::ElfFormat>(
    symbols: &SymbolTable<'_>,
    files: &[ElfInput<'_, F>],
    sections: &Sections,
    placement: &Placement<'_>,
    script: Option<&LayoutScript>,
    options: &LinkOptions,
    linker: &LinkerSymbols,
) {
    // Without a script, the `--defsym`s; with one, they are its first
    // assignments.
    let mut defsyms = Vec::new();
    for &(id, value) in &linker.entries {
        if let Value::Defsym(index) = value
            && let Some((name, expr)) = options.defsym.get(index)
            && let Ok(assignment) = defsym_assignment(name, expr)
        {
            defsyms.push((id, assignment));
        }
    }
    let mut assigned: Vec<Assigned<'_>> = defsyms
        .iter()
        .map(|(_, assignment)| Assigned {
            target: &assignment.target,
            assignment,
            output: None,
        })
        .collect();
    let placed = placement.script.as_deref();
    let resolved = placed.and_then(|p| p.resolved.get());
    if let (Some(script), Some(placed)) = (script, placed) {
        let needed: hashbrown::HashSet<&[u8], foldhash::fast::FixedState> = placed
            .symbol_names
            .iter()
            .enumerate()
            .filter(|(slot, _)| {
                resolved
                    .and_then(|r| r.needed.get(*slot).copied())
                    .unwrap_or(true)
            })
            .map(|(_, name)| name.as_slice())
            .collect();
        let mut found: Vec<(&Assignment, Option<u32>)> = Vec::new();
        for statement in &placed.statements {
            match statement {
                Statement::Assign { assignment, .. } => found.push((assignment, None)),
                Statement::Assert { .. } => {}
                Statement::Output(index) => {
                    for item in placed.stmt(script, *index).iter().flat_map(|s| &s.items) {
                        if let Item::Assign { assignment, .. } = item {
                            found.push((assignment, Some(*index)));
                        }
                    }
                }
            }
        }
        for (assignment, output) in found {
            let Assignment { target, kind, .. } = assignment;
            let provide = matches!(kind, AssignKind::Provide | AssignKind::ProvideHidden);
            if !assignment.is_dot() && (!provide || needed.contains(target.as_slice())) {
                assigned.push(Assigned {
                    target,
                    assignment,
                    output,
                });
            }
        }
    }
    if assigned.is_empty() {
        return;
    }
    let mut context = Context {
        symbols,
        files,
        sections,
        placement,
        defs: resolved.map(|r| r.defs.as_slice()),
        sane_expr: script.is_some_and(|s| s.sane_expr),
        known: HashMap::with_hasher(foldhash::fast::FixedState::with_seed(0x6162_736f)),
        current: None,
        guessed: Cell::new(false),
        unsure: false,
    };
    // Repeated so that references to later assignments settle.
    let mut settled = false;
    for _pass in 0..8 {
        let before = context.known.clone();
        for item in &assigned {
            let known = context.classify(item);
            context.known.insert(item.target, known);
        }
        settled = context.known == before;
        if settled {
            break;
        }
    }
    if !settled {
        return;
    }
    let by_script = placed.is_some();
    for &(id, value) in &linker.entries {
        if matches!(value, Value::Defsym(_) | Value::Script { .. })
            && let Some(known) = context.known.get(symbols.name(id).bytes())
            && !known.unsure
            && !matches!(known.value.section, ValueSection::Relative(_))
            && !(by_script && known.value.from_dot)
        {
            symbols.set_flags(id, ABSOLUTE);
        }
    }
}
