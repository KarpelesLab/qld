//! Range-extension thunks.
//!
//! An AArch64 `bl`/`b` reaches ±128 MiB. When a call is farther than that,
//! the branch goes to a thunk — `adrp x16, target; add x16, x16, :lo12:;
//! br x16` — which reaches ±4 GiB.
//!
//! Thunks are planned after addresses are assigned, so planning changes the
//! addresses it was planned from: [`crate::elf::layout::layout`] repeats the
//! assignment until the set of thunks stops changing (or the round cap is
//! reached), the same fixpoint gold, lld and mold run. Linker-script layout
//! ([`crate::elf::script_layout::engine`]) runs the same fixpoint around
//! its whole address assignment, so script expressions that depend on
//! section sizes see the pools; both finish a round with [`finish`]. Every caller in one
//! pool's reach that branches to the same address shares one thunk, so the
//! table stays small; it is sorted by output section, pool and destination,
//! so it does not depend on scheduling.
//!
//! **Pools.** A pool must be within reach of the callers that use it, so an
//! output section larger than a branch reaches gets more than one:
//! [`Arch::thunk_pool_spacing`] bytes of content apart, plus one at the
//! end, as lld spreads its thunk sections through the output. A caller uses
//! the pool nearest to it ([`Pool::nearest`]). A section smaller than the
//! spacing has exactly one pool, at its end, which is where every pool was
//! before. Branches with a much shorter reach than the spacing
//! (`R_ARM_THM_JUMP19`, `R_ARM_THM_JUMP8`) can still fail to reach one.
//!
//! Pools go only between input sections. One as long as the spacing gets a
//! pool right before it as well as the one after it ([`Spacing`]), so
//! every branch within reach of either end of it has a pool: any input
//! section up to twice a branch's reach, which is as far as lld gets with
//! a thunk section right before or right after the caller's section. A
//! branch in the middle of a longer section has no pool in reach, and the
//! writer reports it ([`super::aarch64::thunk_out_of_reach`]).
//!
//! A pool's position is fixed in *content* offsets — the offsets the
//! section would have if no pool took any space — so it does not move as
//! the pools grow, and layout and planning agree on it round after round.
//!
//! A pool also holds the Cortex-A53 erratum patches
//! ([`super::aarch64_errata`]), after its thunks: 8 bytes each, the moved
//! instruction and a branch back. Their sites depend on addresses too, so
//! they take part in the same fixpoint.
//!
//! PowerPC64 uses the same machinery: its `bl` reaches ±32 MiB, and its
//! thunks (`crate::arch::ppc64::thunk`) also serve calls from code
//! without a TOC pointer to functions that need one or through the PLT,
//! and calls to functions that clobber the TOC pointer. The architecture
//! decides which branches need a thunk and what its key is
//! ([`Arch::branch_thunk`]), so planning and the writer agree.
//!
//! LoongArch64 uses it too: `b`/`bl` (`R_LARCH_B26`) reach ±128 MiB, and a
//! thunk is `pcaddu18i $t0; jirl $zero, $t0`
//! (`crate::arch::loongarch::thunk`), which reaches ±128 GiB. Its code
//! also shrinks ([`super::shrink`]), and that fixpoint runs around this
//! one: each relaxation pass lays out with the bytes the pass before it
//! deleted ([`LayoutInput::relax`]) and plans thunks for those addresses,
//! so a branch's place and its target are mapped through the edits here as
//! the writer maps them.

#![deny(clippy::arithmetic_side_effects)]

use crate::arch::aarch64;
use crate::elf::layout::{Layout, LayoutInput};
use crate::elf::object::SectionKind;
use crate::elf::read::Relocations;
use crate::elf::read::consts::{SHF_ALLOC, SHF_EXECINSTR};
use crate::elf::refs::Def;
use crate::elf::synth::Owner;
use crate::ids::SectionId;
use crate::symbols::SymbolFlags;

use super::aarch64_errata::{self, Site};
use super::{Arch, Branch};

/// How many times layout may be repeated before giving up on a fixpoint.
///
/// A round usually settles everything; what can take one round per pool is
/// a set of patches that depends on page offsets, when a pool shifts the
/// code behind it.
pub const MAX_ROUNDS: u32 = 32;

/// Where one thunk pool goes in its output section.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pool {
    /// The output section (its index in `Placement::outputs`).
    pub output: u32,
    /// Its index among that section's pools, in address order.
    pub index: u32,
    /// Its offset in the section with no pool taking any space, which is
    /// what it is placed from and does not change between rounds.
    pub content: u64,
    /// Its address in the layout that recorded it.
    pub address: u64,
}

impl Pool {
    /// The pool of output section `output` nearest to `place`, which is
    /// the one its callers use.
    ///
    /// Distances are measured in content offsets, which is to say without
    /// what the pools themselves take, so the choice does not depend on
    /// what the pools hold: measured in addresses, a caller right after a
    /// pool and just as near the next one would move its thunk to the
    /// next one as soon as the first holds it, and back once it is empty
    /// again, and layout would never settle.
    #[must_use]
    pub fn nearest(pools: &[Self], output: u32, place: u64) -> Option<u32> {
        let pools = Self::of_output(pools, output);
        // No pool lies between `place` and the first pool after it, so
        // they are as far apart in content as in addresses.
        let at = pools.partition_point(|pool| pool.address < place);
        let content = match pools.get(at) {
            Some(next) => next
                .content
                .saturating_sub(next.address.wrapping_sub(place)),
            // Past the last pool, which is at the end: nothing is.
            None => {
                let last = pools.last()?;
                last.content
                    .saturating_add(place.wrapping_sub(last.address))
            }
        };
        let at = pools.partition_point(|pool| pool.content < content);
        let from = at.saturating_sub(1);
        // Pools with no content between them are equally near: the first
        // is the one used.
        let first = pools.get(from).map_or(from, |pool| {
            pools.partition_point(|p| p.content < pool.content)
        });
        pools
            .get(first..)?
            .iter()
            .take(at.saturating_sub(first).saturating_add(1))
            .min_by_key(|pool| (pool.content.abs_diff(content), pool.index))
            .map(|pool| pool.index)
    }

    /// The first pool of output section `output` after `place`, or the
    /// last one when none is.
    #[must_use]
    pub fn after(pools: &[Self], output: u32, place: u64) -> Option<u32> {
        let pools = Self::of_output(pools, output);
        let at = pools.partition_point(|pool| pool.address <= place);
        pools
            .get(at)
            .or_else(|| pools.last())
            .map(|pool| pool.index)
    }

    /// The pools of output section `output` among `pools`, which is sorted
    /// by output section and index, so by address within a section.
    fn of_output(pools: &[Self], output: u32) -> &[Self] {
        let from = pools.partition_point(|pool| pool.output < output);
        let to = pools.partition_point(|pool| pool.output <= output);
        pools.get(from..to).unwrap_or_default()
    }
}

/// Decides, member by member, where the pools of one output section go
/// besides the one at its end. Default and linker-script layout share it.
#[derive(Clone, Copy, Debug)]
pub struct Spacing {
    /// [`Arch::thunk_pool_spacing`]; 0 when the section gets no pools.
    spacing: u64,
    /// The size from which a member gets a pool right before it.
    long: u64,
    /// How many multiples of `spacing` have their pool.
    boundaries: u64,
}

/// How far apart the pools of a link of `arch` are, given the Arm
/// processor the output is for ([`super::arm::Isa`]) and
/// `--stub-group-size`.
#[must_use]
pub fn spacing(
    arch: Arch,
    arm: Option<&super::arm::Prepared>,
    options: &crate::args::LinkOptions,
) -> Spacing {
    let default = match arm {
        // A Thumb `bl` reaches 4 MiB before ARMv6T2, a quarter of what it
        // does since.
        Some(arm) if !arm.isa.long_bl => arch.thunk_pool_spacing() / 4,
        _ => arch.thunk_pool_spacing(),
    };
    // 1 and -1 are "a suitable default"; a group may always be smaller
    // than the size asked for.
    let spacing = match options.stub_group_size.map(i64::unsigned_abs) {
        None | Some(1) => default,
        Some(size) => size.clamp(default.min(1), default),
    };
    Spacing {
        spacing,
        long: default,
        boundaries: 0,
    }
}

impl Spacing {
    /// For a section whose pools are `spacing` bytes of content apart.
    #[must_use]
    pub fn new(spacing: u64) -> Self {
        Self {
            spacing,
            long: spacing,
            boundaries: 0,
        }
    }

    /// Whether a pool goes before the next member, which is `size` bytes
    /// long and would start `content` bytes into the section's content
    /// ([`Pool::content`]).
    ///
    /// One does when the content has passed the next multiple of the
    /// spacing, so no caller is far from a pool. One also does before a
    /// member as long as the spacing itself: its branches can only use
    /// the pools on either side of it, so it gets one right before it
    /// (the one after it follows from the first rule), and every branch
    /// of an input section up to twice a branch's reach has a pool within
    /// reach. lld likewise puts a thunk section right before or right
    /// after an input section no other one is in reach of.
    pub fn pool_before(&mut self, content: u64, size: u64) -> bool {
        if self.spacing == 0 {
            return false;
        }
        let crossed = self
            .boundaries
            .checked_add(1)
            .and_then(|next| next.checked_mul(self.spacing))
            .is_some_and(|boundary| content >= boundary);
        if crossed {
            self.boundaries = self.boundaries.saturating_add(1);
        }
        crossed || size >= self.long
    }
}

/// One planned thunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Thunk {
    /// The output section (its index in `Placement::outputs`) whose callers
    /// use this thunk.
    pub output: u32,
    /// The pool of that section it is in ([`Pool::index`]).
    pub pool: u32,
    /// The address the thunk branches to.
    pub target: u64,
    /// Offset of the thunk in its output section.
    pub offset: u64,
}

/// One planned Cortex-A53 erratum patch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Patch {
    /// The instruction it replaces.
    pub site: Site,
    /// The pool it is in ([`Pool::index`]).
    pub pool: u32,
    /// Offset of the patch in the site's output section.
    pub offset: u64,
}

/// The thunks of a link, sorted by output section and destination, and
/// the erratum patches, sorted by output section and site.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Thunks {
    /// Every thunk, sorted.
    pub entries: Vec<Thunk>,
    /// Every erratum patch, sorted.
    pub patches: Vec<Patch>,
    /// The architecture whose thunks these are.
    pub arch: Arch,
    /// The last pool of each output section whose other pools take whole
    /// pages, sorted: `(output, pool)`. Empty unless patches depend on
    /// page offsets, which must then not change with what a pool holds.
    pub paged: Vec<(u32, u32)>,
}

impl Thunks {
    /// Whether no thunk and no patch is needed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.patches.is_empty()
    }

    /// The bytes the thunks and patches of pool `pool` of output section
    /// `output` occupy, which is what layout reserves for it.
    #[must_use]
    pub fn size_of(&self, output: u32, pool: u32) -> u64 {
        let bytes = self
            .thunk_bytes(output, pool)
            .saturating_add(self.patch_bytes(output, pool));
        self.pool_size(output, pool, bytes)
    }

    /// The bytes the thunks of one pool occupy.
    fn thunk_bytes(&self, output: u32, pool: u32) -> u64 {
        let from = self
            .entries
            .partition_point(|t| (t.output, t.pool) < (output, pool));
        self.entries
            .get(from..)
            .unwrap_or_default()
            .iter()
            .take_while(|t| (t.output, t.pool) == (output, pool))
            .fold(0, |sum: u64, t| {
                sum.saturating_add(self.arch.thunk_size_of(t.target))
            })
    }

    /// The room a pool holding `bytes` bytes takes ([`Thunks::paged`]).
    fn pool_size(&self, output: u32, pool: u32, bytes: u64) -> u64 {
        let paged = self
            .paged
            .binary_search_by_key(&output, |&(output, _)| output)
            .ok()
            .and_then(|at| self.paged.get(at))
            .is_some_and(|&(_, last)| pool < last);
        if paged {
            bytes.checked_next_multiple_of(0x1000).unwrap_or(bytes)
        } else {
            bytes
        }
    }

    /// The bytes the erratum patches of one pool occupy.
    #[must_use]
    pub fn patch_bytes(&self, output: u32, pool: u32) -> u64 {
        let count = self
            .patches
            .iter()
            .filter(|p| (p.site.output, p.pool) == (output, pool))
            .count();
        u64::try_from(count)
            .unwrap_or(0)
            .saturating_mul(aarch64::ERRATUM_PATCH_SIZE)
    }

    /// The offset in its output section of the thunk of pool `pool` of
    /// `output` that branches to `target`.
    #[must_use]
    pub fn offset_of(&self, output: u32, pool: u32, target: u64) -> Option<u64> {
        let at = self
            .entries
            .binary_search_by_key(&(output, pool, target), |t| (t.output, t.pool, t.target))
            .ok()?;
        self.entries.get(at).map(|t| t.offset)
    }

    /// Builds the AArch64 table from the destinations each pool needs,
    /// with `content` giving where each pool goes.
    #[must_use]
    pub fn build(needed: Vec<(u32, u32, u64)>, content: &dyn Fn(u32, u32) -> u64) -> Self {
        Self::build_for(Arch::AArch64, needed, content)
    }

    /// Builds the table of `arch` from the `(output, pool, key)` thunk keys
    /// each pool needs ([`Arch::branch_thunk`]). `content` gives a pool's
    /// offset in its output section with no pool taking space
    /// ([`Pool::content`]); the pools before it push it further along.
    #[must_use]
    pub fn build_for(
        arch: Arch,
        mut needed: Vec<(u32, u32, u64)>,
        content: &dyn Fn(u32, u32) -> u64,
    ) -> Self {
        needed.sort_unstable();
        needed.dedup();
        let entries = needed
            .into_iter()
            .map(|(output, pool, target)| Thunk {
                output,
                pool,
                target,
                offset: 0,
            })
            .collect();
        let mut thunks = Self {
            entries,
            patches: Vec::new(),
            arch,
            paged: Vec::new(),
        };
        thunks.assign(content);
        thunks
    }

    /// Makes every pool but the last of each output section of `pools`
    /// take whole pages.
    #[must_use]
    pub fn with_pages(mut self, pools: &[Pool], content: &dyn Fn(u32, u32) -> u64) -> Self {
        self.paged = pools
            .chunk_by(|a, b| a.output == b.output)
            .filter_map(|of_output| of_output.last())
            .filter(|last| last.index > 0)
            .map(|last| (last.output, last.index))
            .collect();
        self.assign(content);
        self
    }

    /// Adds patches for `sites` (sorted by output section and address),
    /// each in the pool `pool_of` puts it in, after that pool's thunks.
    #[must_use]
    pub fn with_patches(
        mut self,
        sites: Vec<Site>,
        pool_of: &dyn Fn(&Site) -> u32,
        content: &dyn Fn(u32, u32) -> u64,
    ) -> Self {
        self.patches = sites
            .into_iter()
            .map(|site| Patch {
                pool: pool_of(&site),
                site,
                offset: 0,
            })
            .collect();
        self.patches
            .sort_unstable_by_key(|p| (p.site.output, p.pool, p.site.address));
        self.assign(content);
        self
    }

    /// Gives every thunk and patch its offset: pool after pool in each
    /// output section, thunks first, each pool starting where its content
    /// offset falls once the pools before it have been inserted.
    fn assign(&mut self, content: &dyn Fn(u32, u32) -> u64) {
        let arch = self.arch;
        let (mut thunk_at, mut patch_at) = (0usize, 0usize);
        let mut output = None;
        // What the pools of this output section have added to its offsets.
        let mut extra = 0u64;
        loop {
            // The next pool holding anything, in order.
            let next_thunk = self.entries.get(thunk_at).map(|t| (t.output, t.pool));
            let next_patch = self.patches.get(patch_at).map(|p| (p.site.output, p.pool));
            let key = match (next_thunk, next_patch) {
                (Some(thunk), Some(patch)) => thunk.min(patch),
                (Some(key), None) | (None, Some(key)) => key,
                (None, None) => break,
            };
            if output != Some(key.0) {
                output = Some(key.0);
                extra = 0;
            }
            let at = content(key.0, key.1).saturating_add(extra);
            // Layout aligns a pool to 4 before reserving it.
            let start = at.saturating_add(3) & !3;
            let mut next = start;
            while let Some(thunk) = self.entries.get_mut(thunk_at)
                && (thunk.output, thunk.pool) == key
            {
                thunk.offset = next;
                next = next.saturating_add(arch.thunk_size_of(thunk.target));
                thunk_at = thunk_at.saturating_add(1);
            }
            while let Some(patch) = self.patches.get_mut(patch_at)
                && (patch.site.output, patch.pool) == key
            {
                patch.offset = next;
                next = next.saturating_add(aarch64::ERRATUM_PATCH_SIZE);
                patch_at = patch_at.saturating_add(1);
            }
            let used = self.pool_size(key.0, key.1, next.saturating_sub(start));
            extra = extra
                .saturating_add(used)
                .saturating_add(start.saturating_sub(at));
        }
    }

    /// The bytes of the thunks of output section `output`, whose contents
    /// start at address `base`, as `(offset, bytes)` pairs.
    #[must_use]
    pub fn render(&self, output: u32, base: u64) -> Vec<(u64, Vec<u8>)> {
        let mut out = Vec::new();
        for thunk in self.entries.iter().filter(|t| t.output == output) {
            let size = usize::try_from(self.arch.thunk_size_of(thunk.target)).unwrap_or(0);
            let mut bytes = vec![0u8; size];
            let address = base.wrapping_add(thunk.offset);
            if self
                .arch
                .write_thunk(&mut bytes, 0, address, thunk.target)
                .is_ok()
            {
                out.push((thunk.offset, bytes));
            }
        }
        out
    }
}

/// A thunk or erratum patch with its final address, for the writer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Placed {
    /// The output section its callers are in.
    pub output: u32,
    /// The address it branches to; for a patch, the address of the
    /// instruction it replaces.
    pub target: u64,
    /// The thunk's own address.
    pub address: u64,
    /// For an erratum patch, the input section and offset of the
    /// instruction it replaces; `None` for a range-extension thunk.
    pub patch: Option<(SectionId, u64)>,
}

/// Where the pools of one output section went in a round of layout:
/// `(index, content offset, offset)` for each, in address order
/// ([`Pool`]).
pub type SectionPools = [(u32, u64, u64)];

/// Finishes a round of layout once every output section has its address:
/// records where each pool of `sections` went (`pools_of` gives an output
/// section's [`SectionPools`]), renders the thunks of `thunks` into the
/// sections' data, reserves one block per pool for the erratum patches,
/// and returns the pools and the thunks and patches with their addresses,
/// both sorted. Default and linker-script layout share it.
pub fn finish<'p>(
    thunks: &Thunks,
    sections: &mut [crate::elf::layout::OutSection<'_>],
    pools_of: &dyn Fn(u32) -> Option<&'p SectionPools>,
) -> (Vec<Pool>, Vec<Placed>) {
    let mut pools: Vec<Pool> = Vec::new();
    for section in sections.iter() {
        let Some(list) = pools_of(section.output) else {
            continue;
        };
        for &(index, content, offset) in list {
            pools.push(Pool {
                output: section.output,
                index,
                content,
                address: section.addr.wrapping_add(offset),
            });
        }
    }
    pools.sort_unstable();
    let mut placed: Vec<Placed> = Vec::new();
    if thunks.is_empty() {
        return (pools, placed);
    }
    for section in sections.iter_mut() {
        for (offset, bytes) in thunks.render(section.output, section.addr) {
            section.data.push((offset, bytes));
        }
    }
    for entry in &thunks.entries {
        let Some(section) = sections.iter().find(|s| s.output == entry.output) else {
            continue;
        };
        placed.push(Placed {
            output: entry.output,
            target: entry.target,
            address: section.addr.wrapping_add(entry.offset),
            patch: None,
        });
    }
    // Erratum patches: one block after the thunks of every pool that holds
    // any, which the writer fills once the patched sections are relocated.
    for group in thunks
        .patches
        .chunk_by(|a, b| (a.site.output, a.pool) == (b.site.output, b.pool))
    {
        let Some(first) = group.first() else {
            continue;
        };
        let Some(section) = sections.iter_mut().find(|s| s.output == first.site.output) else {
            continue;
        };
        let size = group
            .len()
            .saturating_mul(usize::try_from(aarch64::ERRATUM_PATCH_SIZE).unwrap_or(usize::MAX));
        section.data.push((first.offset, vec![0; size]));
    }
    for patch in &thunks.patches {
        let Some(section) = sections.iter().find(|s| s.output == patch.site.output) else {
            continue;
        };
        placed.push(Placed {
            output: patch.site.output,
            target: patch.site.address,
            address: section.addr.wrapping_add(patch.offset),
            patch: Some((patch.site.section, patch.site.offset)),
        });
    }
    placed.sort_unstable();
    (pools, placed)
}

/// The erratum patches among `placed` (sorted, as `Layout::thunks` is) whose
/// sites are in output section `output` between addresses `start` and
/// `end`.
pub fn patches_in(
    placed: &[Placed],
    output: u32,
    start: u64,
    end: u64,
) -> impl Iterator<Item = &Placed> {
    let from = placed.partition_point(|p| (p.output, p.target) < (output, start));
    placed
        .get(from..)
        .unwrap_or_default()
        .iter()
        .take_while(move |p| p.output == output && p.target < end)
        .filter(|p| p.patch.is_some())
}

/// The address of the PLT entry `owner` is called through, if it has one.
fn plt_address<F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, '_, F>,
    layout: &Layout<'_>,
    owner: Owner,
) -> Option<u64> {
    crate::elf::values::plt_address(input.synth, layout, owner)
}

/// The GOT word `owner`'s stub jumps through (0 when there is none, which
/// the writer reports).
fn slot_of<F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, '_, F>,
    layout: &Layout<'_>,
    owner: Owner,
) -> u64 {
    crate::elf::values::plt_slot_address(input.synth, layout, owner).unwrap_or(0)
}

/// The address a `bl`/`b` against `symbol` of `file` ends up branching to,
/// as the writer will compute it, whether that is a stub (and the GOT word
/// it jumps through), and the callee's `st_other`.
fn branch_target<F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, '_, F>,
    layout: &Layout<'_>,
    file: usize,
    symbol: u32,
    addend: i64,
) -> Option<(u64, Option<u64>, u8)> {
    let refs = &input.refs;
    let mut target = refs.target(file, symbol as usize)?;
    if input.synth.arch == Arch::Ppc64Be {
        target = super::ppc64_dot::called(refs, target);
    }
    let owner = match target.global {
        Some(id) => Owner::Global(id),
        None => Owner::Local {
            file: u32::try_from(file).unwrap_or(u32::MAX),
            symbol,
        },
    };
    if target.is_ifunc()
        && let Some(stub) = crate::elf::values::iplt_address(input.synth, layout, owner)
    {
        return Some((stub, Some(slot_of(input, layout, owner)), 0));
    }
    let flags = target
        .global
        .map_or(SymbolFlags::EMPTY, |id| refs.symbols.flags(id));
    if flags.contains(SymbolFlags::NEEDS_PLT | crate::elf::export::PREEMPTIBLE)
        && let Some(plt) = plt_address(input, layout, owner)
    {
        return Some((plt, Some(slot_of(input, layout, owner)), 0));
    }
    // PowerPC64 ELFv1: the symbol names a function descriptor, so the
    // branch really goes to the code its first doubleword points at.
    if input.synth.arch == Arch::Ppc64Be
        && let Some((owner, entry)) = super::ppc64_elfv1::descriptor(refs, &target, addend)
    {
        return branch_target(input, layout, owner, entry.symbol, entry.addend);
    }
    let st_other = target.raw.map_or(0, |raw| raw.st_other);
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
            // Linker relaxation moves the symbol with its code (LoongArch;
            // no edits on the other architectures that have thunks).
            let value = input.relax.map_or(value, |relax| relax.map(id, value));
            layout
                .section_addr
                .get(id.index())
                .copied()?
                .wrapping_add(value)
        }
        Def::Absolute(value) => value,
        // A script assignment or `--defsym`, as this round of layout
        // places it.
        Def::Linker(id) => linker_address(input, layout, id)?,
        // Symbol 0: the addend is an absolute address (what an assembler
        // makes of a branch to an absolute symbol it resolved itself).
        Def::Undefined { .. } if symbol == 0 => 0,
        // Common and shared-library symbols are not branch targets in
        // code qld links; anything left is resolved to zero and reported
        // by the writer if it really is out of range.
        _ => return None,
    };
    Some((address.wrapping_add_signed(addend), None, st_other))
}

/// The address linker-defined symbol `id` has in `layout`, which is what
/// a branch to it goes to once symbol values are final: the value a
/// linker script assignment (or, under a script, a `--defsym`) took in
/// this round of layout, or a `--defsym` expression evaluated against it.
/// Thunks are planned before [`crate::elf::values::Addresses`] gives
/// linker-defined symbols their values, so planning works them out here
/// itself. `None` for the other linker-defined symbols (section bounds
/// such as `_end`), which are not branch targets.
pub fn linker_address<F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, '_, F>,
    layout: &Layout<'_>,
    id: crate::ids::SymbolId,
) -> Option<u64> {
    if let Some(value) = script_value(input, layout, id) {
        return Some(value);
    }
    crate::elf::defined::early_defsym_value(&input.refs, layout, input.options, id, &|other| {
        symbol_address(input, layout, other)
    })
}

/// The value a linker script gave symbol `id` in `layout`, if one did.
fn script_value<F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, '_, F>,
    layout: &Layout<'_>,
    id: crate::ids::SymbolId,
) -> Option<u64> {
    if layout.script_symbols.is_empty() {
        return None;
    }
    let name = input.refs.symbols.name(id);
    layout
        .script_symbols
        .iter()
        .rev()
        .find(|s| s.defined && s.name.as_slice() == name.bytes())
        .map(|s| s.value)
}

/// The address of global symbol `id` in `layout`, for a `--defsym`
/// expression that reads it; 0 for what layout does not place.
fn symbol_address<F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, '_, F>,
    layout: &Layout<'_>,
    id: crate::ids::SymbolId,
) -> u64 {
    let refs = &input.refs;
    match refs.global_target(id, true).def {
        Def::Section {
            file,
            section,
            value,
        } => {
            let Some(sid) = refs.sections.id(file, section) else {
                return 0;
            };
            let sid = refs.sections.resolve(sid).unwrap_or(sid);
            if layout.section_shndx.get(sid.index()).copied().unwrap_or(0) == 0 {
                return 0;
            }
            let value = input.relax.map_or(value, |relax| relax.map(sid, value));
            layout
                .section_addr
                .get(sid.index())
                .copied()
                .unwrap_or(0)
                .wrapping_add(value)
        }
        Def::Absolute(value) => value,
        Def::Linker(_) => script_value(input, layout, id).unwrap_or(0),
        _ => 0,
    }
}

/// Plans the thunks the layout in `layout` needs; `layout` says where the
/// pools it reserved space for are ([`Pool`]).
#[must_use]
pub fn plan<F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, '_, F>,
    layout: &Layout<'_>,
) -> Thunks {
    let arch = input.synth.arch;
    if !arch.needs_thunks() {
        return Thunks::default();
    }
    // Arm thunks also interwork, so their planning knows the instruction
    // set of both ends.
    if arch.is_arm() {
        return super::arm::thunks::plan(input, layout);
    }
    let refs = &input.refs;
    let mut needed: Vec<(u32, u32, u64)> = Vec::new();
    for (file_index, file) in refs.files.iter().enumerate() {
        let Some(object) = &file.object else {
            continue;
        };
        for (section_index, section) in object.sections.iter().enumerate() {
            let section_index = u32::try_from(section_index).unwrap_or(u32::MAX);
            let flags = section.header.sh_flags;
            if section.relocs == 0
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
            let Some(Ok(Some(relocations))) = object
                .section(section.relocs)
                .map(|r| object.elf.relocation_section(section.relocs, &r.header))
            else {
                continue;
            };
            let Relocations::Rela(relas) = relocations.relocations else {
                continue;
            };
            for rel in relas.iter() {
                if !arch.is_thunk_branch(rel.r_type) {
                    continue;
                }
                // Where the branch is once linker relaxation has deleted
                // what it deletes before it (LoongArch).
                let offset = input
                    .relax
                    .map_or(rel.offset, |relax| relax.map(id, rel.offset));
                let place = base.wrapping_add(offset);
                let Some((target, stub_slot, st_other)) =
                    branch_target(input, layout, file_index, rel.symbol, rel.addend)
                else {
                    continue;
                };
                // PowerPC64: a callee in another TOC group, and in the
                // ELFv1 ABI the descriptor that has its TOC pointer.
                let switched = if input.synth.toc.is_empty() {
                    None
                } else {
                    refs.target(file_index, rel.symbol as usize)
                        .filter(|target| {
                            super::ppc64_toc::switches_toc(
                                &input.synth.toc,
                                refs,
                                file_index,
                                target,
                                rel.addend,
                            )
                        })
                };
                let mut slot = stub_slot;
                if arch == Arch::Ppc64Be
                    && slot.is_none()
                    && let Some(callee) = &switched
                {
                    slot = super::ppc64_elfv1::callee_descriptor(
                        refs,
                        &|id| layout.section_addr.get(id.index()).copied(),
                        input.relax,
                        callee,
                        rel.addend,
                    );
                }
                let branch = Branch {
                    r_type: rel.r_type,
                    place,
                    target,
                    st_other,
                    via_stub: stub_slot.is_some(),
                    slot,
                    toc_switch: switched.is_some(),
                    keeps_toc: false,
                };
                if let Some(key) = arch.branch_thunk(branch) {
                    let pool = Pool::nearest(&layout.pools, output, place).unwrap_or(0);
                    needed.push((output, pool, key));
                }
            }
        }
    }
    let sites = if arch == Arch::AArch64 {
        aarch64_errata::scan(refs, layout, input.options)
    } else {
        Vec::new()
    };
    if needed.is_empty() && sites.is_empty() {
        return Thunks::default();
    }
    let content = pool_content(layout);
    let pool_of =
        |site: &Site| Pool::nearest(&layout.pools, site.output, site.address).unwrap_or(0);
    Thunks::build_for(arch, needed, &content).with_patches(sites, &pool_of, &content)
}

/// Where each pool of `layout` goes, ignoring what the pools take: the
/// offsets [`Thunks::build_for`] places from, which do not change between
/// rounds.
pub fn pool_content(layout: &Layout<'_>) -> impl Fn(u32, u32) -> u64 {
    move |output: u32, pool: u32| -> u64 {
        layout
            .pools
            .binary_search_by_key(&(output, pool), |p| (p.output, p.index))
            .ok()
            .and_then(|at| layout.pools.get(at))
            .map_or(0, |p| p.content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thunks_are_shared_and_ordered() {
        let plan = Thunks::build(
            vec![
                (1, 0, 0x9000_0000),
                (1, 0, 0x8000_0000),
                (1, 0, 0x9000_0000),
            ],
            &|_, _| 0x100,
        );
        assert_eq!(plan.entries.len(), 2);
        assert_eq!(plan.size_of(1, 0), 2 * aarch64::THUNK_SIZE);
        assert_eq!(plan.offset_of(1, 0, 0x8000_0000), Some(0x100));
        assert_eq!(
            plan.offset_of(1, 0, 0x9000_0000),
            Some(0x100 + aarch64::THUNK_SIZE)
        );
        assert_eq!(plan.offset_of(2, 0, 0x8000_0000), None);
    }

    #[test]
    fn a_pool_starts_where_the_ones_before_it_left_off() {
        // Two pools of one output section, 0x1000 bytes of content apart:
        // the second one moves by what the first one took.
        let plan = Thunks::build(
            vec![
                (1, 0, 0x8000_0000),
                (1, 1, 0x9000_0000),
                (2, 0, 0xa000_0000),
            ],
            &|_, pool| u64::from(pool) * 0x1000,
        );
        assert_eq!(plan.offset_of(1, 0, 0x8000_0000), Some(0));
        assert_eq!(
            plan.offset_of(1, 1, 0x9000_0000),
            Some(0x1000 + aarch64::THUNK_SIZE)
        );
        // Another output section starts its own accounting.
        assert_eq!(plan.offset_of(2, 0, 0xa000_0000), Some(0));
    }

    #[test]
    fn pools_go_at_the_spacing_and_around_long_members() {
        let mut spacing = Spacing::new(0x100);
        // Short members: a pool once the content passes each multiple.
        assert!(!spacing.pool_before(0, 0x80));
        assert!(!spacing.pool_before(0x80, 0x90));
        assert!(spacing.pool_before(0x110, 0x10));
        assert!(!spacing.pool_before(0x120, 0x10));
        // A long member gets one before it, and the next member one too,
        // which is the pool after the long one.
        assert!(spacing.pool_before(0x130, 0x400));
        assert!(spacing.pool_before(0x530, 0x10));
        // The multiples the long member passed are caught up one member
        // at a time, as before.
        assert!(spacing.pool_before(0x540, 0x10));
        // No pools at all without a spacing.
        let mut none = Spacing::new(0);
        assert!(!none.pool_before(0x1000, 0x1000));
    }

    #[test]
    fn the_stub_group_size_is_at_most_the_default_spacing() {
        let of = |size| {
            let mut options = crate::args::LinkOptions::new();
            options.stub_group_size = size;
            spacing(Arch::AArch64, None, &options).spacing
        };
        let default = Arch::AArch64.thunk_pool_spacing();
        for size in [None, Some(1), Some(-1), Some(i64::MIN)] {
            assert_eq!(of(size), default);
        }
        assert_eq!(of(Some(0x1000)), 0x1000);
        assert_eq!(of(Some(-0x1000)), 0x1000);
        assert_eq!(of(Some(0)), 1);
    }

    #[test]
    fn pages_keep_offsets_whatever_a_pool_holds() {
        let pool = |index, address| Pool {
            output: 1,
            index,
            content: address,
            address,
        };
        let pools = [pool(0, 0x1000), pool(1, 0x2000)];
        let content = |_, index| pools[index as usize].content;
        let plan = Thunks::build(vec![(1, 0, 0x8000_0000), (1, 1, 0x8000_0000)], &content)
            .with_pages(&pools, &content);
        assert_eq!(plan.size_of(1, 0), 0x1000);
        assert_eq!(plan.size_of(1, 1), aarch64::THUNK_SIZE);
        assert_eq!(plan.offset_of(1, 1, 0x8000_0000), Some(0x3000));
        // The first pool after a place, and the last one past them all.
        assert_eq!(Pool::after(&pools, 1, 0x800), Some(0));
        assert_eq!(Pool::after(&pools, 1, 0x1000), Some(1));
        assert_eq!(Pool::after(&pools, 1, 0x5000), Some(1));
        assert_eq!(Pool::after(&pools, 2, 0), None);
    }

    #[test]
    fn the_nearest_pool_is_the_one_used() {
        let pool = |index, address| Pool {
            output: 1,
            index,
            content: address - 0x1000,
            address,
        };
        let pools = [pool(0, 0x1000), pool(1, 0x9000)];
        assert_eq!(Pool::nearest(&pools, 1, 0x2000), Some(0));
        assert_eq!(Pool::nearest(&pools, 1, 0x8000), Some(1));
        assert_eq!(Pool::nearest(&pools, 2, 0x2000), None);
    }

    #[test]
    fn what_a_pool_holds_does_not_change_who_uses_it() {
        // A section at 0x1000: a pool at its start, 0x20 bytes of code,
        // a pool, 0x10 bytes of code, and the pool at the end.
        let pool = |index, content, address| Pool {
            output: 1,
            index,
            content,
            address,
        };
        let empty = [
            pool(0, 0, 0x1000),
            pool(1, 0x20, 0x1020),
            pool(2, 0x30, 0x1030),
        ];
        // A caller 4 bytes after the middle pool uses it.
        assert_eq!(Pool::nearest(&empty, 1, 0x1024), Some(1));
        // And still does once that pool holds 12 bytes, which puts its
        // start 16 bytes before the caller and the last pool 12 after.
        let filled = [
            pool(0, 0, 0x1000),
            pool(1, 0x20, 0x1020),
            pool(2, 0x30, 0x103c),
        ];
        assert_eq!(Pool::nearest(&filled, 1, 0x1030), Some(1));
        // Code before the first pool's contents, and past the last pool.
        assert_eq!(Pool::nearest(&filled, 1, 0x1004), Some(0));
        assert_eq!(Pool::nearest(&filled, 1, 0x2000), Some(2));
    }

    #[test]
    fn patches_follow_the_thunks_of_their_pool() {
        let site = |output, address| Site {
            output,
            address,
            section: SectionId::new(0),
            offset: address,
            erratum: aarch64_errata::Erratum::E843419,
        };
        let plan = Thunks::build(vec![(1, 0, 0x8000_0000)], &|_, _| 0x100).with_patches(
            vec![site(1, 0x10), site(1, 0x20), site(2, 0x30)],
            &|_| 0,
            &|_, _| 0x100,
        );
        assert_eq!(plan.patches[0].offset, 0x100 + aarch64::THUNK_SIZE);
        assert_eq!(
            plan.patches[1].offset,
            0x100 + aarch64::THUNK_SIZE + aarch64::ERRATUM_PATCH_SIZE
        );
        assert_eq!(plan.patches[2].offset, 0x100);
        assert_eq!(
            plan.size_of(1, 0),
            aarch64::THUNK_SIZE + 2 * aarch64::ERRATUM_PATCH_SIZE
        );
        assert_eq!(plan.patch_bytes(2, 0), aarch64::ERRATUM_PATCH_SIZE);
        assert!(!plan.is_empty());
    }

    #[test]
    fn patches_are_not_thunks() {
        let placed = [
            Placed {
                output: 1,
                target: 0x40,
                address: 0x200,
                patch: None,
            },
            Placed {
                output: 1,
                target: 0x40,
                address: 0x210,
                patch: Some((SectionId::new(3), 0x40)),
            },
        ];
        let found: Vec<u64> = patches_in(&placed, 1, 0, 0x100)
            .map(|p| p.address)
            .collect();
        assert_eq!(found, [0x210]);
        assert_eq!(patches_in(&placed, 1, 0x41, 0x100).count(), 0);
        assert_eq!(patches_in(&placed, 2, 0, u64::MAX).count(), 0);
    }

    #[test]
    fn rendered_thunks_branch_to_their_target() {
        let plan = Thunks::build(vec![(0, 0, 0x8000_1000)], &|_, _| 0);
        let rendered = plan.render(0, 0x1000);
        assert_eq!(rendered.len(), 1);
        let (offset, bytes) = &rendered[0];
        assert_eq!(*offset, 0);
        let words: Vec<u32> = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect();
        assert_eq!(words[2], aarch64::BR_X16);
        // adrp x16, page(0x80001000) - page(0x1000); add x16, x16, #0
        assert_eq!(words[0] & 0x1f, 16);
        assert_eq!(words[1], 0x9100_0210);
    }
}
