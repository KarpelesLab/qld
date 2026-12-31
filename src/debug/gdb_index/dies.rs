//! Reading the DIEs of a unit, shared by the index builders: the names of
//! `.gdb_index` ([`super::scan`]) and the entries of `.debug_names`
//! (`debug_names::scan`) keep different things of a DIE, which their
//! `DieRecord` says. Attributes no record wants are skipped, runs of
//! fixed-size ones at once.

use super::input::{DebugObject, Malformed, Reader, Section};
use super::unit::{self, Abbrev, AbbrevTable, UnitHeader, Value};

// Attributes.
pub(crate) const DW_AT_LOCATION: u64 = 0x02;
pub(crate) const DW_AT_ABSTRACT_ORIGIN: u64 = 0x31;
pub(crate) const DW_AT_DECLARATION: u64 = 0x3c;
pub(crate) const DW_AT_EXTERNAL: u64 = 0x3f;
pub(crate) const DW_AT_SPECIFICATION: u64 = 0x47;
pub(crate) const DW_AT_SIGNATURE: u64 = 0x69;

/// No DIE (or the unit DIE, as a parent).
pub(crate) const NONE: u32 = u32::MAX;

/// What an index builder keeps of a DIE.
pub(crate) trait DieRecord<'a>: Sized {
    /// Whether attribute `at` of a DIE with tag `tag` is read (and given to
    /// [`attribute`](Self::attribute)). `DW_AT_declaration` and
    /// `DW_AT_external` always are, unless the abbreviation already gives
    /// their value ([`Shape`]).
    fn wants(tag: u64, at: u64) -> bool;

    /// The record of a DIE at `offset` of its section, before its
    /// attributes; `parent` is the index of its parent, or [`NONE`].
    fn start(offset: usize, parent: u32, shape: &Shape) -> Self;

    /// Takes the value of an attribute, read at `pos` of the section.
    fn attribute(&mut self, at: u64, value: Value<'a>, pos: usize, unit: &UnitHeader);

    /// Whether the DIE is kept. The children of one that is not have
    /// [`NONE`] as their parent.
    fn keep(&self) -> bool {
        true
    }
}

/// What an abbreviation alone says of the DIEs that use it.
#[derive(Clone, Copy)]
pub(crate) struct Shape {
    /// The tag.
    pub tag: u64,
    /// Whether they have children.
    pub children: bool,
    /// Whether they have a `DW_AT_abstract_origin`.
    pub abstract_origin: bool,
    /// Whether they have a `DW_AT_declaration` that is present by form.
    pub declaration: bool,
    /// Whether they have a `DW_AT_external` that is present by form.
    pub external: bool,
    /// Whether they have an address attribute: `DW_AT_low_pc`,
    /// `DW_AT_high_pc`, `DW_AT_ranges` or `DW_AT_entry_pc`.
    pub address: bool,
    /// Whether they have a `DW_AT_const_value`.
    pub const_value: bool,
}

/// The DIEs of a unit, and the type signatures it refers to.
pub(crate) struct Dies<D> {
    /// The DIEs, in section order.
    pub list: Vec<D>,
    /// The signatures.
    pub signatures: Vec<u64>,
}

/// What reading a DIE does with one attribute.
#[derive(Clone, Copy)]
enum Step {
    /// Skip this many bytes (runs of fixed-size attributes).
    Skip(u64),
    /// Skip a value of this variable-size form.
    Skip1(u64),
    /// Read an attribute the record wants: (attribute, form, implicit
    /// value).
    Read(u64, u64, i64),
    /// Read a type signature (a `DW_FORM_ref_sig8` of any attribute).
    Signature,
}

/// How to read the DIEs of one abbreviation.
struct Plan {
    shape: Shape,
    steps: Vec<Step>,
}

/// Compiles abbreviation `abbrev` for `unit`: attributes the record does
/// not want are skipped, fixed-size runs at once.
fn plan<'a, D: DieRecord<'a>>(abbrev: &Abbrev, unit: &UnitHeader) -> Plan {
    let mut shape = Shape {
        tag: abbrev.tag,
        children: abbrev.children,
        abstract_origin: false,
        declaration: false,
        external: false,
        address: false,
        const_value: false,
    };
    let mut steps = Vec::with_capacity(abbrev.attrs.len());
    let mut run = 0u64;
    let flush = |steps: &mut Vec<Step>, run: &mut u64| {
        if *run > 0 {
            steps.push(Step::Skip(*run));
            *run = 0;
        }
    };
    for &(at, form, implicit) in &abbrev.attrs {
        match at {
            DW_AT_ABSTRACT_ORIGIN => shape.abstract_origin = true,
            unit::DW_AT_LOW_PC
            | unit::DW_AT_HIGH_PC
            | unit::DW_AT_ENTRY_PC
            | unit::DW_AT_RANGES => shape.address = true,
            unit::DW_AT_CONST_VALUE => shape.const_value = true,
            _ => {}
        }
        if matches!(at, DW_AT_DECLARATION | DW_AT_EXTERNAL) {
            if form == unit::DW_FORM_FLAG_PRESENT {
                if at == DW_AT_DECLARATION {
                    shape.declaration = true;
                } else {
                    shape.external = true;
                }
                continue;
            }
            flush(&mut steps, &mut run);
            steps.push(Step::Read(at, form, implicit));
            continue;
        }
        if D::wants(abbrev.tag, at) {
            flush(&mut steps, &mut run);
            steps.push(Step::Read(at, form, implicit));
        } else if form == unit::DW_FORM_REF_SIG8 {
            flush(&mut steps, &mut run);
            steps.push(Step::Signature);
        } else if let Some(size) = unit::fixed_size(form, unit) {
            run = run.saturating_add(size);
        } else {
            flush(&mut steps, &mut run);
            steps.push(Step::Skip1(form));
        }
    }
    flush(&mut steps, &mut run);
    Plan { shape, steps }
}

/// Reads the attributes of a DIE at `offset` whose abbreviation compiled
/// to `plan`.
#[inline]
fn read_planned<'a, D: DieRecord<'a>, F: crate::elf::read::ElfFormat>(
    obj: &DebugObject<'_, 'a, F>,
    info: &Section<'a, F>,
    unit: &UnitHeader,
    plan: &Plan,
    r: &mut Reader<'a>,
    (offset, parent): (usize, u32),
    signatures: &mut Vec<u64>,
) -> Result<D, Malformed> {
    let mut die = D::start(offset, parent, &plan.shape);
    for &step in &plan.steps {
        match step {
            Step::Skip(n) => r.skip(n)?,
            Step::Skip1(form) => unit::skip_value(r, form, unit)?,
            Step::Signature => signatures.push(r.uint(8)?),
            Step::Read(at, form, implicit) => {
                let pos = r.pos();
                let value = unit::read_value(obj, info, r, form, implicit, unit)?;
                if let (DW_AT_SIGNATURE, Value::Signature(s)) = (at, value) {
                    signatures.push(s);
                }
                die.attribute(at, value, pos, unit);
            }
        }
    }
    Ok(die)
}

/// Reads the one DIE at `offset` of `info`, in `unit`; `None` for a null
/// entry.
pub(crate) fn read_die_at<'a, D: DieRecord<'a>, F: crate::elf::read::ElfFormat>(
    obj: &DebugObject<'_, 'a, F>,
    info: &Section<'a, F>,
    unit: &UnitHeader,
    abbrevs: &AbbrevTable,
    offset: usize,
) -> Result<Option<D>, Malformed> {
    let data = info.data.get(..unit.end).unwrap_or_default();
    let mut r = info.reader_over(data, offset);
    let code = r.uleb()?;
    if code == 0 {
        return Ok(None);
    }
    let abbrev = abbrevs
        .get(code)
        .ok_or_else(|| r.error("abbreviation code (not found)"))?;
    let plan = plan::<D>(abbrev, unit);
    let at = (offset, NONE);
    read_planned(obj, info, unit, &plan, &mut r, at, &mut Vec::new()).map(Some)
}

/// Reads the DIEs of a unit after the unit DIE.
pub(crate) fn read_dies<'a, D: DieRecord<'a>, F: crate::elf::read::ElfFormat>(
    obj: &DebugObject<'_, 'a, F>,
    info: &Section<'a, F>,
    unit: &UnitHeader,
    abbrevs: &AbbrevTable,
    start: usize,
) -> Result<Dies<D>, Malformed> {
    let data = info.data.get(..unit.end).unwrap_or_default();
    let mut r = info.reader_over(data, start);
    let mut dies: Vec<D> = Vec::new();
    let mut signatures = Vec::new();
    // Compiled abbreviations, by code (codes are small and dense).
    let mut plans: Vec<Option<Plan>> = Vec::new();
    // Parents of the DIEs being read; the unit DIE is NONE.
    let mut stack: Vec<u32> = vec![NONE];
    while !r.is_empty() {
        let offset = r.pos();
        let code = r.uleb()?;
        if code == 0 {
            stack.pop();
            if stack.is_empty() {
                break;
            }
            continue;
        }
        let slot = usize::try_from(code).ok().filter(|&c| c < 1 << 16);
        let compiled;
        let plan = match slot {
            Some(slot) => {
                if plans.len() <= slot {
                    plans.resize_with(slot.saturating_add(1), || None);
                }
                let entry = plans
                    .get_mut(slot)
                    .ok_or_else(|| r.error("abbreviation code"))?;
                if entry.is_none() {
                    let abbrev = abbrevs
                        .get(code)
                        .ok_or_else(|| r.error("abbreviation code (not found)"))?;
                    *entry = Some(plan::<D>(abbrev, unit));
                }
                entry.as_ref().ok_or_else(|| r.error("abbreviation code"))?
            }
            None => {
                let abbrev = abbrevs
                    .get(code)
                    .ok_or_else(|| r.error("abbreviation code (not found)"))?;
                compiled = plan::<D>(abbrev, unit);
                &compiled
            }
        };
        let parent = stack.last().copied().unwrap_or(NONE);
        let at = (offset, parent);
        let die: D = read_planned(obj, info, unit, plan, &mut r, at, &mut signatures)?;
        let mut index = NONE;
        if die.keep() {
            index = u32::try_from(dies.len()).map_err(|_| r.error("too many DIEs"))?;
            dies.push(die);
        }
        if plan.shape.children {
            stack.push(index);
        }
    }
    Ok(Dies {
        list: dies,
        signatures,
    })
}
