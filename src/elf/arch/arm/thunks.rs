//! Planning Arm range-extension and interworking thunks.
//!
//! The shared framework ([`crate::elf::arch::thunk`]) places thunks in the
//! pools of the output section holding their callers and repeats layout
//! until the set stops changing; this module decides which branches need
//! one and what it must do. A thunk is keyed by its destination, the state
//! of its callers (the thunk is in that state, so the branch to it needs
//! no `blx`) and whether the output is position-independent
//! ([`super::thunk_key`]), so callers that agree on all three share one.

#![deny(clippy::arithmetic_side_effects)]

use crate::args::V4bxFix;
use crate::elf::arch::thunk::Thunks;
use crate::elf::layout::{Layout, LayoutInput};
use crate::elf::object::SectionKind;
use crate::elf::read::consts::{SHF_ALLOC, SHF_EXECINSTR};
use crate::elf::refs::Def;
use crate::elf::synth::Owner;
use crate::symbols::SymbolFlags;

use crate::arch::arm::{ThumbBranch, ThunkKind};
use crate::elf::arch::thunk::Pool;
use crate::elf::synth::Synth;

use super::cortex_a8::{self, Site};
use super::errata::{self, Fixes};
use super::{Branch, Isa, Order, is_thunk_branch, pc_bias, thunk_key};

/// What thunk planning and the writer have to agree on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Style {
    /// Thunks are position-independent.
    pub pic: bool,
    /// The byte order the output's code is written in
    /// ([`super::be8::code_order`]).
    pub code: Order,
    /// The byte order of its data.
    pub data: Order,
    /// What its processor can execute.
    pub isa: Isa,
    /// The workarounds that move instructions to veneers.
    pub fixes: Fixes,
    /// Thunks go after their callers (a negative `--stub-group-size`).
    pub after: bool,
}

impl Style {
    /// The style of a link with `options` and the synthetic sections
    /// `synth`.
    #[must_use]
    pub fn of<F: crate::elf::read::ElfFormat>(
        synth: &Synth,
        options: &crate::args::LinkOptions,
        pic: bool,
    ) -> Self {
        Self {
            pic: pic || options.arm.pic_veneer,
            code: super::be8::code_order::<F>(options),
            data: super::order_of::<F>(),
            isa: synth
                .arm
                .as_deref()
                .map_or_else(Isa::default, |arm| arm.isa),
            fixes: Fixes::new(&options.arm),
            after: options.stub_group_size.is_some_and(|size| size < 0),
        }
    }

    /// Whether the branch at `place` uses the next pool, not the nearest.
    #[must_use]
    pub fn uses_next(&self, place: u64) -> bool {
        self.after || (self.isa.fix_cortex_a8 && cortex_a8::spans_pages(place))
    }

    /// The pool of output section `output` the branch at `place` uses.
    fn pool(&self, pools: &[Pool], output: u32, place: u64) -> u32 {
        if self.uses_next(place) {
            Pool::after(pools, output, place)
        } else {
            Pool::nearest(pools, output, place)
        }
        .unwrap_or(0)
    }

    /// The key of the veneer for the `bx` at `offset` of `data`, when
    /// `--fix-v4bx-interworking` gives it one.
    #[must_use]
    pub fn bx_key(&self, data: &[u8], offset: u64, order: Order) -> Option<u64> {
        if self.fixes.v4bx != V4bxFix::Veneer {
            return None;
        }
        let insn = order.read32(data, usize::try_from(offset).ok()?)?;
        let register = errata::bx_register(insn)?;
        Some(super::special_key(
            0,
            super::ThunkUse::Bx(register),
            self.code,
        ))
    }

    /// The key of the TLS descriptor trampoline for callers in Thumb state
    /// when `thumb`.
    #[must_use]
    pub fn tls_trampoline(&self, thumb: bool) -> u64 {
        super::tls_trampoline_key(
            thumb && !self.isa.blx,
            self.fixes.v4bx == V4bxFix::Mov,
            self.code,
        )
    }
}

/// Where a branch goes, before any thunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Destination {
    /// The address the branch computes: `S + A` plus the PC bias, with
    /// bit 0 set for a Thumb function.
    pub address: u64,
    /// The symbol is a function, so bit 0 of its address gives its state.
    pub function: bool,
    /// The branch goes to a PLT entry or an IFUNC stub.
    pub via_stub: bool,
}

/// Where the branch of relocation `r_type` against symbol `symbol` of
/// `file` goes. `None` when it goes nowhere a thunk could help: an
/// undefined symbol without a PLT entry (the writer makes those a `nop`),
/// or a symbol in a section that is not in the output.
#[must_use]
pub fn destination<F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, '_, F>,
    layout: &Layout<'_>,
    file: usize,
    symbol: u32,
    addend: i64,
    r_type: u32,
) -> Option<Destination> {
    let refs = &input.refs;
    let target = refs.target(file, symbol as usize)?;
    let owner = match target.global {
        Some(id) => Owner::Global(id),
        None => Owner::Local {
            file: u32::try_from(file).unwrap_or(u32::MAX),
            symbol,
        },
    };
    let bias = pc_bias(r_type);
    let stub = |address: u64| {
        Some(Destination {
            address: address.wrapping_add_signed(addend).wrapping_add(bias),
            function: true,
            via_stub: true,
        })
    };
    if target.is_ifunc()
        && let Some(address) = crate::elf::values::iplt_address(input.synth, layout, owner)
    {
        return stub(address);
    }
    let flags = target
        .global
        .map_or(SymbolFlags::EMPTY, |id| refs.symbols.flags(id));
    if flags.contains(SymbolFlags::NEEDS_PLT | crate::elf::export::PREEMPTIBLE)
        && let Some(address) = crate::elf::values::plt_address(input.synth, layout, owner)
    {
        return stub(address);
    }
    let address = match target.def {
        Def::Section {
            file,
            section,
            value,
        } => {
            // `--icf` folds a function into one that may be far away.
            let id = refs.sections.id(file, section)?;
            let id = refs.sections.resolve(id)?;
            if layout.section_shndx.get(id.index()).copied().unwrap_or(0) == 0 {
                return None;
            }
            layout
                .section_addr
                .get(id.index())
                .copied()?
                .wrapping_add(value)
        }
        Def::Absolute(value) => value,
        // A script assignment or `--defsym`, as this round of layout
        // places it.
        Def::Linker(id) => crate::elf::arch::thunk::linker_address(input, layout, id)?,
        // Anything else (undefined, common, shared) is not a branch
        // destination a thunk can serve.
        _ => return None,
    };
    let function = match target.def {
        // An alias of a function interworks as the function does.
        Def::Linker(id) => {
            crate::elf::defined::is_function_early(refs, input.placement, input.options, id)
        }
        _ => target.raw.is_some_and(|raw| {
            matches!(
                raw.kind(),
                crate::elf::read::consts::STT_FUNC | crate::elf::read::consts::STT_GNU_IFUNC
            )
        }),
    };
    Some(Destination {
        address: address.wrapping_add_signed(addend).wrapping_add(bias),
        function,
        via_stub: false,
    })
}

/// The thunk key of `branch`, if it needs one, given how it is resolved.
#[must_use]
pub fn key_of(branch: &Branch, style: &Style) -> Option<u64> {
    let plan = branch.plan();
    if !plan.thunk {
        return None;
    }
    // The thunk `bx`es to the destination, so bit 0 must say which state
    // it is in; it is itself in its callers' state.
    let destination = (branch.destination & !1) | u64::from(plan.thumb_target);
    let kind = ThunkKind {
        thumb: branch.thumb_caller(),
        pic: style.pic,
        form: style.isa.thunk_form(),
    };
    Some(thunk_key(destination, kind, style.code, style.data))
}

/// The key of the Cortex-A8 stub the branch at `site` needs, where `place`
/// is its address and `branch` its relocation, if it has one.
fn erratum_key(site: &Site, place: u64, branch: Option<&Branch>, code: Order) -> Option<u64> {
    let kind = ThumbBranch::of(site.insn)?;
    let Some(branch) = branch else {
        return cortex_a8::stub_key(kind, place, kind.target(site.insn, place), code);
    };
    let plan = branch.plan();
    if plan.thunk {
        // The thunk is in another page ([`Style::uses_next`]).
        return None;
    }
    let kind = match kind {
        ThumbBranch::Call | ThumbBranch::CallArm if plan.thumb_target => ThumbBranch::Call,
        ThumbBranch::Call | ThumbBranch::CallArm => ThumbBranch::CallArm,
        other => other,
    };
    cortex_a8::stub_key(kind, place, branch.destination & !1, code)
}

/// Plans the thunks the layout in `layout` needs; `layout` says where the
/// pools it reserved space for are ([`crate::elf::arch::thunk::Pool`]).
#[must_use]
pub fn plan<F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, '_, F>,
    layout: &Layout<'_>,
) -> Thunks {
    let refs = &input.refs;
    let arch = input.synth.arch;
    let order = super::order_of::<F>();
    let style = Style::of::<F>(input.synth, input.options, input.mode.pic);
    let erratum = input
        .synth
        .arm
        .as_deref()
        .and_then(super::Prepared::cortex_a8);
    let moved = input
        .synth
        .arm
        .as_deref()
        .and_then(|arm| arm.code.as_ref())
        .filter(|_| style.fixes.scans());
    // Descriptors are kept in a shared object only; an executable's
    // accesses are relaxed.
    let tls_trampolines = input.mode.dynamic && input.mode.shared;
    let mut needed: Vec<(u32, u32, u64)> = Vec::new();
    for (file_index, file) in refs.files.iter().enumerate() {
        let Some(object) = &file.object else {
            continue;
        };
        for (section_index, section) in object.sections.iter().enumerate() {
            let section_index = u32::try_from(section_index).unwrap_or(u32::MAX);
            let flags = section.header.sh_flags;
            if (section.relocs == 0 && erratum.is_none() && moved.is_none())
                || flags & (SHF_ALLOC | SHF_EXECINSTR) != (SHF_ALLOC | SHF_EXECINSTR)
                || section.kind == SectionKind::Ignored
                || !refs.sections.is_live_in(file_index, section_index)
            {
                continue;
            }
            let Some(id) = refs.sections.id(file_index, section_index) else {
                continue;
            };
            let shndx = layout.section_shndx.get(id.index()).copied().unwrap_or(0);
            let Some(out) = shndx
                .checked_sub(1)
                .and_then(|p| layout.sections.get(p as usize))
            else {
                continue;
            };
            let output = out.output;
            let base = layout.section_addr.get(id.index()).copied().unwrap_or(0);
            let Ok(data) = object.section_data(section) else {
                continue;
            };
            let sites = erratum.map_or_else(Vec::new, |map| {
                cortex_a8::sites(map, file_index, section_index, data, order, base)
            });
            if let Some(map) = moved {
                let found = errata::scan(&style.fixes, map, file_index, section_index, data, order);
                for site in found.sites {
                    let place = base.wrapping_add(site.offset);
                    let pool = style.pool(&layout.pools, output, place);
                    needed.push((output, pool, site.key(base, style.code)));
                }
            }
            // What relocations say of each site: its branch, or that it is
            // none, and that the branch before it is none.
            let mut relocated: Vec<(Option<Option<Branch>>, bool)> =
                vec![(None, false); sites.len()];
            let mut note = |offset: u64, branch: Option<Branch>| {
                if sites.is_empty() {
                    return;
                }
                if let Ok(at) = sites.binary_search_by_key(&offset, |site| site.offset)
                    && let Some(slot) = relocated.get_mut(at)
                {
                    slot.0 = Some(branch);
                }
                if branch.is_none()
                    && let Ok(at) =
                        sites.binary_search_by_key(&offset.saturating_add(4), |site| site.offset)
                    && let Some(slot) = relocated.get_mut(at)
                {
                    slot.1 = true;
                }
            };
            let relocations = match object.section(section.relocs) {
                Some(r) if section.relocs != 0 => object
                    .elf
                    .relocation_section(section.relocs, &r.header)
                    .ok()
                    .flatten(),
                _ => None,
            };
            if let Some(relocations) = relocations {
                crate::elf::arch::for_each_relocation!(
                    arch,
                    relocations.relocations,
                    data,
                    |rel| {
                        // An unrelaxed TLS descriptor call goes to the
                        // trampoline, which sits in a pool like a thunk.
                        if super::is_tls_call(rel.r_type) {
                            note(rel.offset, None);
                            if tls_trampolines {
                                let place = base.wrapping_add(rel.offset);
                                let pool = style.pool(&layout.pools, output, place);
                                let thumb = rel.r_type == super::R_ARM_THM_TLS_CALL;
                                needed.push((output, pool, style.tls_trampoline(thumb)));
                            }
                            continue;
                        }
                        if rel.r_type == super::R_ARM_V4BX
                            && let Some(key) = style.bx_key(data, rel.offset, order)
                        {
                            let place = base.wrapping_add(rel.offset);
                            needed.push((output, style.pool(&layout.pools, output, place), key));
                        }
                        if !is_thunk_branch(rel.r_type) {
                            continue;
                        }
                        let Some(destination) = destination(
                            input, layout, file_index, rel.symbol, rel.addend, rel.r_type,
                        ) else {
                            note(rel.offset, None);
                            continue;
                        };
                        let at = usize::try_from(rel.offset).unwrap_or(usize::MAX);
                        let insn = match super::patch_of(rel.r_type) {
                            super::Patch::Insn(field) => {
                                field.read_as(data, at, order).unwrap_or(0)
                            }
                            _ => 0,
                        };
                        let place = base.wrapping_add(rel.offset);
                        let branch = Branch {
                            r_type: rel.r_type,
                            insn,
                            place,
                            destination: destination.address,
                            function: destination.function,
                            via_stub: destination.via_stub,
                            isa: style.isa,
                        };
                        note(rel.offset, Some(branch));
                        if let Some(key) = key_of(&branch, &style) {
                            needed.push((output, style.pool(&layout.pools, output, place), key));
                        }
                    }
                );
            }
            for (site, (branch, after_nop)) in sites.iter().zip(&relocated) {
                if (site.after_branch && !after_nop) || matches!(branch, Some(None)) {
                    continue;
                }
                let place = base.wrapping_add(site.offset);
                let branch = branch.as_ref().and_then(Option::as_ref);
                if let Some(key) = erratum_key(site, place, branch, style.code) {
                    needed.push((output, style.pool(&layout.pools, output, place), key));
                }
            }
        }
    }
    if needed.is_empty() {
        return Thunks::default();
    }
    let content = crate::elf::arch::thunk::pool_content(layout);
    let thunks = Thunks::build_for(arch, needed, &content);
    if style.isa.fix_cortex_a8 {
        // What a pool holds must not change where pages end after it.
        thunks.with_pages(&layout.pools, &content)
    } else {
        thunks
    }
}
