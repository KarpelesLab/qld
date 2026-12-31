//! Writing and relocating Arm input sections.
//!
//! The writer's generic loop applies one relocation at a time and knows
//! nothing about instruction sets; Arm branches need more, so its input
//! sections come here instead:
//!
//! - a `bl` whose target is in the other state becomes a `blx` (and back),
//!   and a branch that cannot change state, or cannot reach its target,
//!   goes to the thunk layout planned for it ([`super::thunks`]);
//! - a branch to an undefined weak symbol with no PLT entry becomes a
//!   `nop`, as in GNU ld;
//! - `.ARM.exidx` sections are replaced by the one table ([`super::exidx`])
//!   and `.ARM.attributes` sections by the merged one
//!   ([`super::attributes`]).
//!
//! Everything else — GOT and PLT redirection, dynamic relocations, TLS
//! offsets, tombstones for dead code in debug sections — follows the same
//! [`reloc::decide`] decisions as the scan and the other architectures.

#![deny(clippy::arithmetic_side_effects)]

use crate::arch::arm::{self as insn, Field};
use crate::args::V4bxFix;
use crate::debug::tombstone::DeadTarget;
use crate::diag::Diagnostic;
use crate::elf::export::PREEMPTIBLE;
use crate::elf::object::InputSection;
use crate::elf::read::Relocation;
use crate::elf::read::consts::{SHF_ALLOC, SHF_EXECINSTR, STT_FUNC, STT_GNU_IFUNC};
use crate::elf::refs::{Def, Target};
use crate::elf::reloc::{self, Dynamic};
use crate::elf::scan::location;
use crate::elf::values::Addresses;
use crate::elf::write::{self, WriteInput};
use crate::error::{Error, Result};
use crate::ids::SectionId;
use crate::symbols::SymbolFlags;

use super::super::{ApplyError, GotKind, Kind, Width};
use super::{Branch, SHT_ARM_ATTRIBUTES, SHT_ARM_EXIDX};

/// One input section being written.
pub struct SectionWrite<'s> {
    /// The section.
    pub id: SectionId,
    /// Its file.
    pub file: usize,
    /// Its index in the file.
    pub index: u32,
    /// Its header and kind.
    pub section: &'s InputSection<'s>,
    /// Its input contents.
    pub data: &'s [u8],
    /// Its output address.
    pub base: u64,
}

/// Copies and relocates one Arm input section into `out`.
///
/// # Errors
///
/// Relocation section parse errors; relocation problems are reported to
/// the diagnostic sink instead.
pub fn write_section<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    section: SectionWrite<'_>,
    out: &mut [u8],
) -> Result<()> {
    let (file, index) = (section.file, section.index);
    let replaced = is_replaced(section.section.header.sh_type);
    let (id, base, data, name_of) = (section.id, section.base, section.data, section.section);
    let exec = SHF_ALLOC | SHF_EXECINSTR;
    let code = name_of.header.sh_flags & exec == exec;
    relocate_section(input, section, out)?;
    let arm = input.addresses.synth.arm.as_deref();
    if code
        && !replaced
        && let Some(map) = arm.and_then(super::Prepared::cortex_a8)
    {
        for site in super::cortex_a8::sites(map, file, index, data, super::order_of::<F>(), base) {
            fix_cortex_a8(input, id, base, &site, out);
        }
    }
    let fixes = super::errata::Fixes::new(&input.options.arm);
    if code
        && !replaced
        && fixes.scans()
        && let Some(map) = arm.and_then(|arm| arm.code.as_ref())
    {
        let found = super::errata::scan(&fixes, map, file, index, data, super::order_of::<F>());
        for site in &found.sites {
            move_to_veneer(input, id, base, site, out);
        }
        for &offset in &found.inside_it {
            report_at(
                input,
                id,
                offset,
                "multiple load detected in non-last IT block instruction: STM32L4XX veneer \
                 cannot be generated; use gcc option -mrestrict-it to generate only one \
                 instruction per IT block",
            );
        }
    }
    // BE8: the section was linked big-endian, as its object has it; its
    // code becomes little-endian now that every field is patched.
    if !replaced && let Some(code) = arm.filter(|arm| arm.be8).and_then(|arm| arm.code.as_ref()) {
        code.swap_section(file, index, out);
    }
    Ok(())
}

/// Reports `message` at `offset` of section `id`.
fn report_at<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    id: SectionId,
    offset: u64,
    message: &str,
) {
    let refs = &input.addresses.refs;
    if let Some((file, index)) = refs.sections.locate(id) {
        input.diagnostics.emit(
            Diagnostic::error(message.to_owned())
                .at(location(refs, file, index, offset))
                .order(refs.files.get(file).map_or(0, |f| f.position.raw())),
        );
    }
}

/// Replaces the instruction at `site` of section `id`, which starts at
/// `base`, with a branch to its veneer ([`super::errata`]). A branch keeps
/// the condition of an A32 instruction; that of a T32 one comes from the
/// `it` block it is in, if any.
fn move_to_veneer<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    id: SectionId,
    base: u64,
    site: &super::errata::Site,
    out: &mut [u8],
) {
    let style =
        super::thunks::Style::of::<F>(input.addresses.synth, input.options, input.context.mode.pic);
    let place = base.wrapping_add(site.offset);
    let (field, insn, bias) = match site.kind {
        super::errata::Moved::Vfp => (
            Field::Branch24,
            (site.insn & 0xf000_0000) | 0x0a00_0000,
            insn::ARM_PC_BIAS,
        ),
        _ => (Field::ThumbBranch24, insn::THUMB_B_W, insn::THUMB_PC_BIAS),
    };
    let written = thunk_of(input, &style, id, site.key(base, style.code), place)
        .and_then(|veneer| {
            let offset = veneer.wrapping_sub(place.wrapping_add(bias)) as u32 as i32;
            field.encode(insn, i64::from(offset)).ok()
        })
        .and_then(|word| {
            let at = usize::try_from(site.offset).ok()?;
            field.write_as(out, at, word, super::order_of::<F>())
        });
    if written.is_none() {
        report_at(
            input,
            id,
            site.offset,
            "no veneer within reach of an instruction that an erratum workaround moves",
        );
    }
}

/// The address of the thunk of key `key` that the code at `place` of
/// section `id` uses, in the output section of that section.
fn thunk_of<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    style: &super::thunks::Style,
    id: SectionId,
    key: u64,
    place: u64,
) -> Option<u64> {
    let layout = input.addresses.layout;
    let output = layout
        .section_shndx
        .get(id.index())
        .and_then(|&shndx| layout.output_of_shndx(shndx))?;
    if style.uses_next(place) {
        layout.thunk_after(output, key, place)
    } else {
        layout.thunk_for(output, key, place)
    }
}

/// Sends the relocated branch at `site` of section `id`, which starts at
/// `base`, through its Cortex-A8 stub ([`super::cortex_a8`]) if layout
/// planned one for it: if it goes to its own page and the instruction
/// before it is not a branch.
fn fix_cortex_a8<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    id: SectionId,
    base: u64,
    site: &super::cortex_a8::Site,
    out: &mut [u8],
) {
    let order = super::order_of::<F>();
    let field = Field::ThumbBranch24;
    let at = usize::try_from(site.offset).unwrap_or(usize::MAX);
    let is_branch = |at: Option<usize>| {
        at.and_then(|at| order.read_thumb32(out, at))
            .and_then(insn::ThumbBranch::of)
    };
    let Some(insn) = order.read_thumb32(out, at) else {
        return;
    };
    let Some(branch) = is_branch(Some(at)) else {
        return;
    };
    // A branch before it that relocation left one avoids the erratum.
    if site.after_branch && is_branch(at.checked_sub(4)).is_some() {
        return;
    }
    let place = base.wrapping_add(site.offset);
    let code = super::be8::code_order::<F>(input.options);
    let Some(key) = super::cortex_a8::stub_key(branch, place, branch.target(insn, place), code)
    else {
        return;
    };
    let layout = input.addresses.layout;
    let stub = layout
        .section_shndx
        .get(id.index())
        .and_then(|&shndx| layout.output_of_shndx(shndx))
        .and_then(|output| layout.thunk_after(output, key, place));
    let word = stub.and_then(|stub| {
        let pc = place.wrapping_add(insn::THUMB_PC_BIAS);
        let (insn, pc) = match branch {
            insn::ThumbBranch::Jump | insn::ThumbBranch::Conditional(_) => (insn::THUMB_B_W, pc),
            insn::ThumbBranch::Call => (insn, pc),
            insn::ThumbBranch::CallArm => (insn, pc & !3),
        };
        let offset = stub.wrapping_sub(pc) as u32 as i32;
        field.encode(insn, i64::from(offset)).ok()
    });
    if let Some(word) = word {
        let _ = field.write_as(out, at, word, order);
        return;
    }
    let refs = &input.addresses.refs;
    if let Some((file, index)) = refs.sections.locate(id) {
        input.diagnostics.emit(
            Diagnostic::error(
                "no stub within reach for a branch that needs the Cortex-A8 workaround \
                 (see --no-fix-cortex-a8)"
                    .to_owned(),
            )
            .at(location(refs, file, index, site.offset))
            .order(refs.files.get(file).map_or(0, |f| f.position.raw())),
        );
    }
}

/// Copies one Arm input section into `out` and applies its relocations,
/// in the byte order of its object.
fn relocate_section<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    section: SectionWrite<'_>,
    out: &mut [u8],
) -> Result<()> {
    let arm = input.addresses.synth.arm.as_deref();
    match section.section.header.sh_type {
        SHT_ARM_ATTRIBUTES => {
            if let Some(merged) = arm.and_then(|a| a.attributes.as_ref())
                && merged.first == section.id
            {
                if let Some(dest) = out.get_mut(..merged.bytes.len()) {
                    dest.copy_from_slice(&merged.bytes);
                }
                for problem in &merged.problems {
                    input.diagnostics.emit(Diagnostic::warning(problem.clone()));
                }
                for problem in &merged.errors {
                    input.diagnostics.emit(Diagnostic::error(problem.clone()));
                }
            }
            return Ok(());
        }
        SHT_ARM_EXIDX => {
            if let Some(table) = arm.and_then(|a| a.exidx.as_ref())
                && table.first == section.id
            {
                write_exidx(input, table, section.base, out);
            }
            return Ok(());
        }
        _ => {}
    }
    if let Some(dest) = out.get_mut(..section.data.len()) {
        dest.copy_from_slice(section.data);
    }
    if section.section.relocs == 0 {
        return Ok(());
    }
    let object = input
        .addresses
        .refs
        .files
        .get(section.file)
        .and_then(|f| f.object.as_ref())
        .ok_or_else(|| Error::Internal("unparsed file in output".into()))?;
    let relocations = object
        .section(section.section.relocs)
        .map(|r| {
            object
                .elf
                .relocation_section(section.section.relocs, &r.header)
        })
        .transpose()?
        .flatten();
    let Some(relocations) = relocations.map(|r| r.relocations) else {
        return Ok(());
    };
    let alloc = section.section.header.sh_flags & SHF_ALLOC != 0;
    let tombstone = if alloc {
        crate::debug::tombstone::SectionTombstone::default()
    } else {
        input.tombstones.for_section(section.section.name)
    };
    let writer = Writer {
        input,
        section,
        alloc,
        tombstone,
    };
    let arch = input.context.arch;
    super::super::for_each_relocation!(arch, relocations, writer.section.data, |rel| {
        writer.relocate(&rel, out);
    });
    Ok(())
}

/// Writes the exception index into `out`, the place of the first
/// `.ARM.exidx` input section.
fn write_exidx<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    table: &super::exidx::Table,
    base: u64,
    out: &mut [u8],
) {
    let addresses = input.addresses;
    let refs = &addresses.refs;
    let section_of = |id: SectionId| {
        let (file, index) = refs.sections.locate(id)?;
        let object = refs.files.get(file)?.object.as_ref()?;
        Some((file, object.section(index)?))
    };
    let contents = |id: SectionId| -> Option<&[u8]> {
        let (_, section) = section_of(id)?;
        let (file, _) = refs.sections.locate(id)?;
        let object = refs.files.get(file)?.object.as_ref()?;
        object.elf.section_data(&section.header).ok()
    };
    let size_of = |id: SectionId| section_of(id).map_or(0, |(_, s)| s.header.sh_size);
    let address = |id: SectionId| addresses.section_address(id);
    let mut relocate = |id: SectionId, place: u64, dest: &mut [u8]| {
        relocate_exidx(input, id, place, dest);
    };
    super::exidx::write(
        table,
        base,
        out,
        &address,
        &size_of,
        &contents,
        &mut relocate,
    );
}

/// Applies the relocations of `.ARM.exidx` section `id`, whose contents
/// have been copied to `dest` at address `place`. Its relocations are
/// `R_ARM_PREL31` references to the code it describes and to `.ARM.extab`
/// entries, plus `R_ARM_NONE` markers that keep a personality routine.
fn relocate_exidx<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    id: SectionId,
    place: u64,
    dest: &mut [u8],
) {
    let addresses = input.addresses;
    let refs = &addresses.refs;
    let Some((file, index)) = refs.sections.locate(id) else {
        return;
    };
    let Some(object) = refs.files.get(file).and_then(|f| f.object.as_ref()) else {
        return;
    };
    let Some(section) = object.section(index) else {
        return;
    };
    if section.relocs == 0 {
        return;
    }
    let relocations = object
        .section(section.relocs)
        .and_then(|r| {
            object
                .elf
                .relocation_section(section.relocs, &r.header)
                .ok()?
        })
        .map(|r| r.relocations);
    let Some(relocations) = relocations else {
        return;
    };
    let data = object.elf.section_data(&section.header).unwrap_or_default();
    let arch = input.context.arch;
    super::super::for_each_relocation!(arch, relocations, data, |rel| {
        if rel.r_type != super::R_ARM_PREL31 {
            continue;
        }
        let Some(target) = refs.target(file, rel.symbol as usize) else {
            continue;
        };
        let Some((s, a)) = addresses.symbol_address(&target, rel.addend) else {
            continue;
        };
        let at = usize::try_from(rel.offset).unwrap_or(usize::MAX);
        let value = s
            .wrapping_add_signed(a)
            .wrapping_sub(place.wrapping_add(rel.offset));
        let _ = super::super::write_value_as::<F::Endian>(
            dest,
            at as u64,
            Width::Arm(Field::Prel31),
            value,
        );
    });
}

struct Writer<'s, 'w, 'x, 'a, F: crate::elf::read::ElfFormat> {
    input: &'s WriteInput<'w, 'x, 'a, F>,
    section: SectionWrite<'s>,
    alloc: bool,
    tombstone: crate::debug::tombstone::SectionTombstone,
}

impl<'w, 'x, 'a, F: crate::elf::read::ElfFormat> Writer<'_, 'w, 'x, 'a, F> {
    fn addresses(&self) -> &'w Addresses<'x, 'a, F> {
        self.input.addresses
    }

    fn report(&self, rel: &Relocation, message: String) {
        let refs = &self.addresses().refs;
        let order = refs
            .files
            .get(self.section.file)
            .map_or(0, |f| f.position.raw());
        self.input.diagnostics.emit(
            Diagnostic::error(message)
                .at(location(
                    refs,
                    self.section.file,
                    self.section.index,
                    rel.offset,
                ))
                .order(order),
        );
    }

    fn report_apply(&self, rel: &Relocation, error: ApplyError) {
        self.report_apply_with(rel, error, "");
    }

    /// Reports that `value` does not fit the field of width `width`.
    #[cold]
    fn report_overflow(&self, out: &[u8], rel: &Relocation, width: Width, value: u64) {
        let detail = super::super::overflow::detail::<F::Endian>(out, rel.offset, width, value);
        self.report_apply_with(rel, ApplyError::Overflow, &detail);
    }

    fn report_apply_with(&self, rel: &Relocation, error: ApplyError, detail: &str) {
        let type_name = self.input.context.arch.reloc_label(rel.r_type);
        let name = write::symbol_name(&self.addresses().refs, self.section.file, rel.symbol);
        let message = match error {
            ApplyError::Overflow => {
                format!("relocation {type_name} out of range{detail}; references '{name}'")
            }
            ApplyError::OutOfBounds => {
                format!("relocation {type_name} is outside its section; references '{name}'")
            }
            ApplyError::BadInstruction => format!(
                "relocation {type_name} cannot be applied to this instruction; references '{name}'"
            ),
        };
        self.report(rel, message);
    }

    fn put(&self, out: &mut [u8], rel: &Relocation, width: Width, value: u64) {
        if let Err(error) = super::super::write_value_as::<F::Endian>(out, rel.offset, width, value)
        {
            match error {
                ApplyError::Overflow => self.report_overflow(out, rel, width, value),
                _ => self.report_apply(rel, error),
            }
        }
    }

    /// Writes one relocation.
    #[allow(clippy::too_many_lines)]
    fn relocate(&self, rel: &Relocation, out: &mut [u8]) {
        let addresses = self.addresses();
        let refs = &addresses.refs;
        let context = &self.input.context;
        let section = &self.section;
        let Some(target) = refs.target(section.file, rel.symbol as usize) else {
            return;
        };
        if let Some((from, to)) = write::prohibited_cross_reference(self.input, section.id, &target)
        {
            let name = write::cross_reference_name(refs, section.file, rel.symbol, &target);
            self.report(
                rel,
                format!("prohibited cross reference from {from} to `{name}' in {to}"),
            );
        }
        let flags = target
            .global
            .map_or(SymbolFlags::EMPTY, |id| refs.symbols.flags(id));
        let Ok(decision) = reloc::decide::<F>(
            context,
            rel,
            section.data,
            &target,
            flags,
            section.section.header.sh_flags,
        ) else {
            return; // Reported by the scan.
        };
        let class = decision.class;
        // GNU TLS descriptor accesses are linked by relocation type: the
        // class only says what the access needs.
        if super::is_tls_descriptor(rel.r_type) {
            if self.alloc && decision.problem.is_none() {
                self.tls_descriptor(rel, out, &target, flags);
            }
            return;
        }
        if rel.r_type == super::R_ARM_V4BX {
            self.fix_v4bx(rel, out);
            return;
        }
        if class.kind == Kind::None || (self.alloc && decision.problem.is_some()) {
            return;
        }
        let place = section.base.wrapping_add(rel.offset);
        let owner = Addresses::<F>::owner(&target, section.file, rel.symbol);
        let truncated = |value: u64| {
            crate::debug::tombstone::truncate(value, super::super::width_bytes(class.width))
        };
        if !self.alloc
            && matches!(class.kind, Kind::Abs | Kind::DtpOff)
            && let Some(dead) = write::dead_target(refs, &target)
            && let Some(value) = self.tombstone.get(dead)
        {
            self.put(out, rel, class.width, truncated(value));
            return;
        }
        let Some((mut s, a)) = addresses.symbol_address(&target, rel.addend) else {
            if self.alloc {
                let name = write::symbol_name(refs, section.file, rel.symbol);
                self.report(
                    rel,
                    format!("relocation refers to a symbol in a discarded section: {name}"),
                );
                return;
            }
            let value = self.tombstone.get(DeadTarget::Discarded).unwrap_or(0);
            self.put(out, rel, class.width, truncated(value));
            return;
        };
        let mut via_stub = false;
        if self.alloc {
            if target.is_ifunc()
                && let Some(stub) = addresses.iplt_address(owner)
            {
                s = stub;
                via_stub = true;
            }
            if flags.contains(SymbolFlags::NEEDS_PLT | PREEMPTIBLE)
                && class.kind == Kind::Pc
                && super::is_branch(rel.r_type)
                && let Some(plt) = addresses.plt_address(owner)
            {
                s = plt;
                via_stub = true;
            }
        }
        let sa = s.wrapping_add_signed(a);
        let undefined = matches!(target.def, Def::Undefined { .. }) && !via_stub;
        if super::is_thunk_branch(rel.r_type) {
            self.branch(rel, out, &target, sa, via_stub, undefined);
            return;
        }
        let tls = addresses.layout.tls.unwrap_or_default();
        let tp = tls.tp(context.arch);
        let slot = |kind: GotKind| addresses.got_entry_address(owner, kind);
        let place_for_field = match class.width {
            Width::Arm(field) if field.uses_aligned_place() => place & !3,
            _ => place,
        };
        let value = match class.kind {
            Kind::Abs => match decision.dynamic {
                // `SHT_REL`: the addend stays in the field for the dynamic
                // linker to add the symbol's address to.
                Dynamic::Symbolic(_) => return,
                _ => sa,
            },
            Kind::Pc => sa.wrapping_sub(place_for_field),
            Kind::Got => match slot(class.slot) {
                Some(g) => g.wrapping_add_signed(a).wrapping_sub(place),
                None => {
                    self.report_apply(rel, ApplyError::BadInstruction);
                    return;
                }
            },
            Kind::GotAbs => match slot(class.slot) {
                Some(g) => g.wrapping_add_signed(a),
                None => {
                    self.report_apply(rel, ApplyError::BadInstruction);
                    return;
                }
            },
            Kind::GotSlotRel => match slot(class.slot) {
                Some(g) => g.wrapping_sub(addresses.got_base()).wrapping_add_signed(a),
                None => {
                    self.report_apply(rel, ApplyError::BadInstruction);
                    return;
                }
            },
            Kind::GotRel => sa.wrapping_sub(addresses.got_base()),
            Kind::GotBasePc => addresses
                .got_base()
                .wrapping_add_signed(a)
                .wrapping_sub(place),
            // An undefined (weak) TLS symbol has no offset; GNU ld and lld
            // write the addend.
            Kind::TpOff | Kind::DtpOff if undefined => a as u64,
            Kind::TpOff => sa.wrapping_sub(tp),
            // Arm has no local-dynamic relaxation: `__tls_get_addr` returns
            // the start of the module's block, whatever the output is.
            Kind::DtpOff => sa.wrapping_sub(tls.start),
            // The RWPI forms: the symbol's offset from the start of its
            // segment.
            Kind::PageOff if super::is_segment_base(rel.r_type) => {
                let Some(base) = self.segment_base(&target, s) else {
                    let name = write::symbol_name(refs, section.file, rel.symbol);
                    self.report(
                        rel,
                        format!(
                            "relocation {} needs a symbol defined in a section; \
                             references '{name}'",
                            context.arch.reloc_label(rel.r_type)
                        ),
                    );
                    return;
                };
                let value = sa.wrapping_sub(base);
                if super::is_checked_movw(rel.r_type) && value >= 0x1_0000 {
                    let range = super::super::overflow::Range::new(0, 0xffff);
                    let detail = range
                        .explain(value as i64)
                        .map(|text| format!(": {text}"))
                        .unwrap_or_default();
                    self.report_apply_with(rel, ApplyError::Overflow, &detail);
                    return;
                }
                value
            }
            // The static-base group relocations: the symbol's offset in
            // its output section.
            Kind::PageOff if super::is_static_base(rel.r_type) => {
                match self.static_base(&target, s) {
                    Some(base) => sa.wrapping_sub(base),
                    None => {
                        let name = write::symbol_name(refs, section.file, rel.symbol);
                        self.report(
                            rel,
                            format!(
                                "relocation {} needs a symbol defined in a section; \
                                 references '{name}'",
                                context.arch.reloc_label(rel.r_type)
                            ),
                        );
                        return;
                    }
                }
            }
            _ => {
                self.report_apply(rel, ApplyError::BadInstruction);
                return;
            }
        };
        self.put(out, rel, class.width, value);
    }

    /// Writes a branch: interworking, thunks and undefined weak targets.
    fn branch(
        &self,
        rel: &Relocation,
        out: &mut [u8],
        target: &Target,
        sa: u64,
        via_stub: bool,
        undefined: bool,
    ) {
        let super::Patch::Insn(field) = super::patch_of(rel.r_type) else {
            return;
        };
        let at = usize::try_from(rel.offset).unwrap_or(usize::MAX);
        let order = super::order_of::<F>();
        let Some(insn) = field.read_as(out, at, order) else {
            self.report_apply(rel, ApplyError::OutOfBounds);
            return;
        };
        // A branch to an undefined weak symbol without a PLT entry has
        // nowhere to go: GNU ld writes a `nop`. The addend, usually minus
        // the PC bias, does not matter.
        if undefined && (matches!(target.def, Def::Undefined { weak: true }) || sa == 0) {
            let isa = self.style().isa;
            let nop = match (super::is_thumb_branch(rel.r_type), isa) {
                (true, isa) if isa.movw => insn::THUMB_NOP_W,
                // `b .+4; nop`, before Thumb-2.
                (true, _) => 0xe000_bf00,
                (false, isa) => {
                    let nop = if isa.arm_nop {
                        insn::NOP
                    } else {
                        insn::MOV_R0_R0
                    };
                    (insn & 0xf000_0000) | (nop & 0x0fff_ffff)
                }
            };
            if field.write_as(out, at, nop, order).is_none() {
                self.report_apply(rel, ApplyError::OutOfBounds);
            }
            return;
        }
        let place = self.section.base.wrapping_add(rel.offset);
        let function = via_stub
            || match target.def {
                // An alias of a function interworks as the function does.
                Def::Linker(id) => {
                    crate::elf::defined::is_function(&self.addresses().refs, self.input.linker, id)
                }
                _ => target
                    .raw
                    .is_some_and(|raw| matches!(raw.kind(), STT_FUNC | STT_GNU_IFUNC)),
            };
        let branch = Branch {
            r_type: rel.r_type,
            insn,
            place,
            destination: sa.wrapping_add(super::pc_bias(rel.r_type)),
            function,
            via_stub,
            isa: self.style().isa,
        };
        let plan = branch.plan();
        let caller_thumb = branch.thumb_caller();
        let (destination, thumb_target) = if plan.thunk {
            let Some(address) = self.thunk_address(&branch) else {
                let source = place.wrapping_add(super::pc_bias(rel.r_type));
                let value = branch.destination.wrapping_sub(source) as u32 as i32;
                self.report_overflow(out, rel, Width::Arm(field), i64::from(value) as u64);
                return;
            };
            // The thunk is in the caller's state, and the branch reaches
            // it directly.
            (address, caller_thumb)
        } else {
            (branch.destination, plan.thumb_target)
        };
        let source = place.wrapping_add(super::pc_bias(rel.r_type));
        let (insn, value) = match (caller_thumb, thumb_target) {
            // A32 to A32.
            (false, false) => {
                let insn = if insn::is_arm_blx(insn) {
                    insn::arm_bl(insn)
                } else {
                    insn
                };
                (insn, destination.wrapping_sub(source))
            }
            // A32 to Thumb: `blx`, whose H bit takes bit 1 of the offset.
            (false, true) => {
                match insn::arm_blx(i64::from(destination.wrapping_sub(source) as u32 as i32)) {
                    Ok(word) => {
                        if field.write_as(out, at, word, order).is_none() {
                            self.report_apply(rel, ApplyError::OutOfBounds);
                        }
                        return;
                    }
                    Err(_) => {
                        let value = destination.wrapping_sub(source) as u32 as i32;
                        let value = i64::from(value) as u64;
                        self.report_overflow(out, rel, Width::Arm(field), value);
                        return;
                    }
                }
            }
            // Thumb to Thumb.
            (true, true) => {
                let insn = if rel.r_type == super::R_ARM_THM_CALL {
                    insn::thumb_set_blx(insn, false)
                } else {
                    insn
                };
                (insn, (destination & !1).wrapping_sub(source))
            }
            // Thumb to A32: `blx`, which branches from the aligned PC.
            (true, false) => {
                let value = destination.wrapping_sub(source & !3);
                (insn::thumb_set_blx(insn, true), value.wrapping_add(3) & !3)
            }
        };
        let value = i64::from(value as u32 as i32);
        match field.encode(insn, value) {
            Ok(word) => {
                if field.write_as(out, at, word, order).is_none() {
                    self.report_apply(rel, ApplyError::OutOfBounds);
                }
            }
            Err(_) => self.report_overflow(out, rel, Width::Arm(field), value as u64),
        }
    }

    /// `B(S)` of a static-base relocation against `target`, whose address
    /// is `s`: the address of the output section that defines the symbol,
    /// as in GNU ld, and 0 for an absolute or undefined weak symbol.
    /// `None` when the symbol is defined by a shared object.
    fn static_base(&self, target: &Target, s: u64) -> Option<u64> {
        let addresses = self.addresses();
        let layout = addresses.layout;
        match target.def {
            // An undefined weak symbol is 0, whatever it is relative to.
            Def::Absolute(_) | Def::Undefined { weak: true } => Some(0),
            Def::Section { file, section, .. } => {
                let id = addresses.refs.sections.id(file, section)?;
                let shndx = layout.section_shndx.get(id.index()).copied()?;
                let position = usize::try_from(shndx.checked_sub(1)?).ok()?;
                layout.sections.get(position).map(|out| out.addr)
            }
            Def::Undefined { .. } | Def::Shared(_) => None,
            // A common or linker-defined symbol: the allocated section
            // its address is in.
            _ => layout
                .sections
                .iter()
                .filter(|out| out.flags & SHF_ALLOC != 0 && out.addr <= s)
                .filter(|out| s.wrapping_sub(out.addr) < out.size.max(1))
                .map(|out| out.addr)
                .next_back(),
        }
    }

    /// `B(S)` of an RWPI relocation against `target`, whose address is
    /// `s`: the address of the first section of the `PT_LOAD` segment
    /// that holds the symbol's output section, as in lld. `None` when the
    /// symbol is not in an allocated section (absolute, undefined or
    /// defined by a shared object), which lld refuses too.
    fn segment_base(&self, target: &Target, s: u64) -> Option<u64> {
        let layout = self.addresses().layout;
        let section = match target.def {
            Def::Absolute(_) | Def::Undefined { .. } | Def::Shared(_) => return None,
            Def::Linker(id)
                if self
                    .addresses()
                    .refs
                    .symbols
                    .flags(id)
                    .contains(crate::elf::defined::ABSOLUTE) =>
            {
                return None;
            }
            _ => self.static_base(target, s)?,
        };
        let Some(segment) = layout.segments.iter().find(|seg| {
            seg.p_type == crate::elf::read::consts::PT_LOAD
                && seg.vaddr <= section
                && section.wrapping_sub(seg.vaddr) < seg.memsz.max(1)
        }) else {
            return Some(section);
        };
        layout
            .sections
            .iter()
            .filter(|out| out.flags & SHF_ALLOC != 0)
            .filter(|out| {
                out.addr >= segment.vaddr && out.addr.wrapping_sub(segment.vaddr) < segment.memsz
            })
            .map(|out| out.addr)
            .min()
            .or(Some(section))
    }

    /// Links one relocation of a GNU TLS descriptor access
    /// (`-mtls-dialect=gnu2`):
    ///
    /// ```text
    ///     ldr r0, 1f
    /// 2:  bl  var(tlscall)            @ R_ARM_TLS_CALL
    ///     ...
    /// 1:  .word var(tlsdesc) + (. - 2b)   @ R_ARM_TLS_GOTDESC
    /// ```
    ///
    /// or, in place of the `bl`, the inline sequence `add r0, pc, r0;
    /// ldr r1, [r0, #4]; blx r1`, each instruction marked
    /// `R_ARM_TLS_DESCSEQ`. Either way `r0` ends up holding the variable's
    /// offset from the thread pointer.
    ///
    /// In a shared object the word locates the variable's descriptor (two
    /// GOT words with a `R_ARM_TLS_DESC` relocation) and the `bl` goes to
    /// the TLS trampoline, which calls the descriptor's resolver. In an
    /// executable the access is relaxed, with GNU ld's rewrites: to
    /// initial-exec (the word locates the GOT entry holding the offset,
    /// and the call loads it) or to local-exec (the word is the offset,
    /// and the call is a `nop`).
    fn tls_descriptor(
        &self,
        rel: &Relocation,
        out: &mut [u8],
        target: &Target,
        flags: SymbolFlags,
    ) {
        use crate::elf::arch::TlsMode;
        let addresses = self.addresses();
        let context = &self.input.context;
        let order = super::order_of::<F>();
        let mode = reloc::classify_context(context, target, flags).tls;
        let relax = match mode {
            TlsMode::Dynamic => None,
            TlsMode::InitialExec => Some(insn::TlsRelax::InitialExec),
            TlsMode::LocalExec => Some(insn::TlsRelax::LocalExec),
        };
        let at = usize::try_from(rel.offset).unwrap_or(usize::MAX);
        let place = self.section.base.wrapping_add(rel.offset);
        let written = |result: Option<()>| {
            if result.is_none() {
                self.report_apply(rel, ApplyError::OutOfBounds);
            }
        };
        match rel.r_type {
            super::R_ARM_TLS_GOTDESC => {
                let owner = Addresses::<F>::owner(target, self.section.file, rel.symbol);
                // The addend is the distance back to the instruction that
                // uses the word, with bit 0 set when it is Thumb.
                let back = rel.addend;
                let thumb = back & 1 != 0;
                let value = match mode {
                    TlsMode::LocalExec => {
                        let tls = addresses.layout.tls.unwrap_or_default();
                        match addresses.symbol_address(target, 0) {
                            Some((s, _)) if !matches!(target.def, Def::Undefined { .. }) => {
                                s.wrapping_sub(tls.tp(context.arch))
                            }
                            _ => 0,
                        }
                    }
                    TlsMode::InitialExec => {
                        let Some(slot) = addresses.got_entry_address(owner, GotKind::TpOff) else {
                            self.report_apply(rel, ApplyError::BadInstruction);
                            return;
                        };
                        // What `ldr r0, [pc, r0]` (A32) or `add r0, pc`
                        // (Thumb) at the instruction adds: its PC.
                        let bias = if thumb { -5 } else { -8 };
                        slot.wrapping_sub(place)
                            .wrapping_add_signed(back)
                            .wrapping_add_signed(bias)
                    }
                    TlsMode::Dynamic => {
                        let Some(slot) = addresses.got_entry_address(owner, GotKind::TlsDesc)
                        else {
                            self.report_apply(rel, ApplyError::BadInstruction);
                            return;
                        };
                        let user = rel
                            .offset
                            .checked_sub((back & !1).unsigned_abs())
                            .filter(|_| back >= 0)
                            .and_then(|user| usize::try_from(user).ok());
                        let field = if thumb {
                            Field::ThumbBranch24
                        } else {
                            Field::Branch24
                        };
                        // A 16-bit Thumb instruction is the first halfword
                        // alone.
                        let data = self.section.data;
                        let user = user.and_then(|user| match order.read16(data, user) {
                            Some(half)
                                if thumb && half & 0xf000 != 0xf000 && half & 0xf800 != 0xe800 =>
                            {
                                Some(u32::from(half))
                            }
                            _ => field.read_as(data, user, order),
                        });
                        let Some(bias) = user.and_then(|insn| insn::tls_gotdesc_bias(insn, thumb))
                        else {
                            self.report_apply(rel, ApplyError::BadInstruction);
                            return;
                        };
                        slot.wrapping_sub(place)
                            .wrapping_add_signed(back)
                            .wrapping_add_signed(bias)
                    }
                };
                written(order.write32(out, at, value as u32));
            }
            super::R_ARM_TLS_CALL => match relax {
                None => self.tls_call(rel, out, false),
                Some(insn::TlsRelax::InitialExec) => {
                    written(order.write32(out, at, insn::LDR_R0_PC_R0));
                }
                Some(insn::TlsRelax::LocalExec) => {
                    written(order.write32(out, at, insn::MOV_R0_R0));
                }
            },
            super::R_ARM_THM_TLS_CALL => match relax {
                None => self.tls_call(rel, out, true),
                Some(insn::TlsRelax::InitialExec) => {
                    written(order.write_thumb32(out, at, insn::THUMB_ADD_R0_PC_LDR_R0));
                }
                Some(insn::TlsRelax::LocalExec) => {
                    written(order.write_thumb32(out, at, insn::THUMB_NOP_W));
                }
            },
            super::R_ARM_TLS_DESCSEQ => {
                let Some(relax) = relax else { return };
                match order
                    .read32(out, at)
                    .map(|insn| insn::relax_tls_descseq(insn, relax))
                {
                    Some(Some(insn)) => written(order.write32(out, at, insn)),
                    Some(None) => self.report_apply(rel, ApplyError::BadInstruction),
                    None => self.report_apply(rel, ApplyError::OutOfBounds),
                }
            }
            super::R_ARM_THM_TLS_DESCSEQ16 => {
                let Some(relax) = relax else { return };
                match order
                    .read16(out, at)
                    .map(|insn| insn::relax_thumb_tls_descseq(insn, relax))
                {
                    Some(Some(insn)) => written(order.write16(out, at, insn)),
                    Some(None) => self.report_apply(rel, ApplyError::BadInstruction),
                    None => self.report_apply(rel, ApplyError::OutOfBounds),
                }
            }
            super::R_ARM_THM_TLS_DESCSEQ32 => {
                let Some(relax) = relax else { return };
                match order
                    .read_thumb32(out, at)
                    .map(|insn| super::relax_thumb32_tls_descseq(insn, relax))
                {
                    Some(Some(insn)) => written(order.write_thumb32(out, at, insn)),
                    Some(None) => self.report_apply(rel, ApplyError::BadInstruction),
                    None => self.report_apply(rel, ApplyError::OutOfBounds),
                }
            }
            _ => {}
        }
    }

    /// Writes an unrelaxed `bl var(tlscall)`: a call of the TLS
    /// trampoline, which is A32, so a Thumb caller's `bl` becomes `blx`.
    fn tls_call(&self, rel: &Relocation, out: &mut [u8], thumb: bool) {
        let order = super::order_of::<F>();
        let at = usize::try_from(rel.offset).unwrap_or(usize::MAX);
        let place = self.section.base.wrapping_add(rel.offset);
        let field = if thumb {
            Field::ThumbBranch24
        } else {
            Field::Branch24
        };
        let Some(insn) = field.read_as(out, at, order) else {
            self.report_apply(rel, ApplyError::OutOfBounds);
            return;
        };
        let key = self.style().tls_trampoline(thumb);
        let Some(trampoline) = self.thunk_at(key, place) else {
            self.report_apply(rel, ApplyError::Overflow);
            return;
        };
        let (insn, value) = if thumb && !self.style().isa.blx {
            let source = place.wrapping_add(insn::THUMB_PC_BIAS);
            (
                insn::thumb_set_blx(insn, false),
                trampoline.wrapping_sub(source),
            )
        } else if thumb {
            let source = place.wrapping_add(insn::THUMB_PC_BIAS) & !3;
            (
                insn::thumb_set_blx(insn, true),
                trampoline.wrapping_sub(source),
            )
        } else {
            let source = place.wrapping_add(insn::ARM_PC_BIAS);
            let insn = if insn::is_arm_blx(insn) {
                insn::arm_bl(insn)
            } else {
                insn
            };
            (insn, trampoline.wrapping_sub(source))
        };
        match field.encode(insn, i64::from(value as u32 as i32)) {
            Ok(word) => {
                if field.write_as(out, at, word, order).is_none() {
                    self.report_apply(rel, ApplyError::OutOfBounds);
                }
            }
            Err(_) => {
                let value = i64::from(value as u32 as i32) as u64;
                self.report_overflow(out, rel, Width::Arm(field), value);
            }
        }
    }

    /// The address of the thunk `branch` goes through.
    fn thunk_address(&self, branch: &Branch) -> Option<u64> {
        let key = super::thunks::key_of(branch, &self.style())?;
        self.thunk_at(key, branch.place)
    }

    /// What this section and thunk planning agree on.
    fn style(&self) -> super::thunks::Style {
        super::thunks::Style::of::<F>(
            self.addresses().synth,
            self.input.options,
            self.input.context.mode.pic,
        )
    }

    /// Replaces the `bx` an `R_ARM_V4BX` marks as `--fix-v4bx` or
    /// `--fix-v4bx-interworking` asks. The PC has no Thumb bit, so `bx pc`
    /// is a `mov` either way, as in GNU ld.
    fn fix_v4bx(&self, rel: &Relocation, out: &mut [u8]) {
        let style = self.style();
        let order = super::order_of::<F>();
        let at = usize::try_from(rel.offset).unwrap_or(usize::MAX);
        if style.fixes.v4bx == V4bxFix::Keep || !self.alloc {
            return;
        }
        let Some(insn) = order.read32(out, at) else {
            self.report_apply(rel, ApplyError::OutOfBounds);
            return;
        };
        let word = match style.bx_key(out, rel.offset, order) {
            None => super::errata::bx_to_mov(insn),
            Some(key) => {
                let place = self.section.base.wrapping_add(rel.offset);
                let source = place.wrapping_add(insn::ARM_PC_BIAS);
                let word = self.thunk_at(key, place).and_then(|veneer| {
                    let offset = veneer.wrapping_sub(source) as u32 as i32;
                    let branch = (insn & 0xf000_0000) | 0x0a00_0000;
                    Field::Branch24.encode(branch, i64::from(offset)).ok()
                });
                let Some(word) = word else {
                    self.report_apply(rel, ApplyError::Overflow);
                    return;
                };
                word
            }
        };
        if Field::Branch24.write_as(out, at, word, order).is_none() {
            self.report_apply(rel, ApplyError::OutOfBounds);
        }
    }

    /// The address of the thunk of key `key` the branch at `place` uses,
    /// in the output section of the section being written.
    fn thunk_at(&self, key: u64, place: u64) -> Option<u64> {
        thunk_of(self.input, &self.style(), self.section.id, key, place)
    }
}

/// Whether the writer handles section `header` itself, rather than
/// copying and relocating it: the merged `.ARM.attributes` and the one
/// exception index take the place of their first input section, and the
/// others are empty.
#[must_use]
pub fn is_replaced(sh_type: u32) -> bool {
    matches!(sh_type, SHT_ARM_ATTRIBUTES | SHT_ARM_EXIDX)
}

/// The size and alignment of Arm input section `id` in the output: the
/// merged `.ARM.attributes` or the whole exception index for the first
/// such section, nothing for the others.
#[must_use]
pub fn member_size(
    prepared: Option<&super::Prepared>,
    id: SectionId,
    sh_type: u32,
    size: u64,
    align: u64,
) -> (u64, u64) {
    match sh_type {
        SHT_ARM_ATTRIBUTES => match prepared.and_then(|p| p.attributes.as_ref()) {
            Some(merged) if merged.first == id => {
                (u64::try_from(merged.bytes.len()).unwrap_or(0), 1)
            }
            Some(_) => (0, 1),
            None => (size, align),
        },
        SHT_ARM_EXIDX => match prepared.and_then(|p| p.exidx.as_ref()) {
            Some(table) if table.first == id => (table.size, 4),
            Some(_) => (0, 4),
            None => (size, align),
        },
        _ => (size, align),
    }
}
