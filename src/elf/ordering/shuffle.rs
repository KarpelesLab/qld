//! Seeded input-section shuffles and padding. Shuffles change ordering
//! keys before explicit ordering. Padding changes offsets after ordering.
//! Both leave section IDs, archive order and symbol resolution intact.

#![deny(clippy::arithmetic_side_effects)]

use crate::args::{LinkOptions, MagicMode, SeparateCode};
use crate::debug::tombstone::Glob;
use crate::elf::arch::Arch;
use crate::elf::object::SectionKind;
use crate::elf::read::ElfFormat;
use crate::elf::read::consts::{SHF_EXECINSTR, SHF_LINK_ORDER, SHF_WRITE};
use crate::elf::refs::Refs;
use crate::error::{Error, Result};
use crate::ids::SectionId;
use crate::passes::BitSet;

use super::Placement;

/// Build the inverse permutation, indexed by the original section IDs.
/// Each pattern permutes only its matching slots in the previous order.
pub(super) fn ranks<F: ElfFormat>(
    refs: &Refs<'_, '_, F>,
    placement: &Placement<'_>,
    rules: &[(String, u32)],
) -> Result<Vec<u32>> {
    if rules.is_empty() {
        return Ok(Vec::new());
    }
    let mut sections = Vec::new();
    for (file, input) in refs.files.iter().enumerate() {
        let Some(object) = &input.object else {
            continue;
        };
        for (index, section) in object.sections.iter().enumerate() {
            if section.kind != SectionKind::Regular || section.header.sh_flags & SHF_LINK_ORDER != 0
            {
                continue;
            }
            let Some(id) = refs
                .sections
                .id(file, u32::try_from(index).unwrap_or(u32::MAX))
            else {
                continue;
            };
            if refs.sections.is_live(id)
                && let Some(output) = placement.output_of(id)
                && placement
                    .outputs
                    .get(output as usize)
                    .is_some_and(|o| super::reorders(o.name))
            {
                sections.push((id, section.name));
            }
        }
    }
    let ids: Vec<SectionId> = sections.iter().map(|&(id, _)| id).collect();
    let mut positions = Vec::new();
    for (pattern, seed) in rules {
        let glob = Glob::new(pattern.as_bytes())
            .filter(|_| !pattern.is_empty())
            .ok_or_else(|| Error::Option(format!("--shuffle-sections: invalid glob {pattern}")))?;
        positions.clear();
        positions.extend(
            sections
                .iter()
                .enumerate()
                .filter_map(|(i, (_, name))| glob.matches(name).then_some(i)),
        );
        permute(&mut sections, &positions, *seed);
    }
    let mut ranks: Vec<u32> = (0..refs.sections.len())
        .map(|i| u32::try_from(i).unwrap_or(u32::MAX))
        .collect();
    // Keep non-participating slots fixed, including linker-owned metadata.
    for ((id, _), rank) in sections.into_iter().zip(ids) {
        if let Some(slot) = ranks.get_mut(id.index()) {
            *slot = rank.as_u32();
        }
    }
    Ok(ranks)
}

/// The indices are distinct and come from enumerating this same slice.
fn permute<T>(items: &mut [T], positions: &[usize], seed: u32) {
    if positions.len() < 2 {
        return;
    }
    if seed == u32::MAX {
        for (&a, &b) in positions
            .iter()
            .zip(positions.iter().rev())
            .take(positions.len() / 2)
        {
            items.swap(a, b);
        }
        return;
    }
    let mut random = Mt19937::new(crate::output::random::shuffle_seed(seed));
    // lld uses a forward Fisher-Yates shuffle with a 32-bit MT19937
    // draw modulo the number of remaining slots, independent of libc++.
    let mut rest = positions;
    while let Some((&first, tail)) = rest.split_first() {
        let offset = (random.next() as usize)
            .checked_rem(rest.len())
            .unwrap_or(0);
        if let Some(&other) = rest.get(offset) {
            items.swap(first, other);
        }
        rest = tail;
    }
}

/// Drawn in output order before the parallel sizing pass. Member slots
/// refer to the final order, after any shuffling and explicit ordering.
pub(crate) struct SectionPadding {
    leading: u64,
    extra: BitSet,
}

impl SectionPadding {
    /// Extra space before alignment. The leading draw is less than a page,
    /// the occasional second draw inserts one whole alignment unit.
    pub(crate) fn before(&self, index: usize, alignment: u64) -> u64 {
        let leading = if index == 0 { self.leading } else { 0 };
        if self.extra.get(index) {
            leading.saturating_add(alignment)
        } else {
            leading
        }
    }
}

/// Each triple gives an output index, its member count and, for scripts
/// with PHDRS, its explicit load segment. Otherwise use the output's load
/// permissions, which are known before address assignment. Recreating the
/// same plan on every layout round keeps thunks and relaxation stable.
pub(crate) fn padding(
    options: &LinkOptions,
    arch: Arch,
    placement: &Placement<'_>,
    ordered: impl Iterator<Item = (usize, usize, Option<usize>)>,
) -> Vec<SectionPadding> {
    let Some(seed) = options.randomize_section_padding else {
        return Vec::new();
    };
    let page = options
        .max_page_size
        .filter(|p| p.is_power_of_two())
        .unwrap_or_else(|| arch.default_max_page());
    let separate = options.execute_only
        || options
            .separate_code
            .map_or(arch.separate_code_by_default(), |s| s != SeparateCode::None);
    let mask = if options.magic != MagicMode::Normal {
        0
    } else if separate {
        SHF_EXECINSTR | SHF_WRITE
    } else {
        SHF_WRITE
    };
    let mut random = Mt19937::new(seed);
    let mut plan: Vec<_> = (0..placement.outputs.len())
        .map(|_| SectionPadding {
            leading: 0,
            extra: BitSet::new(0),
        })
        .collect();
    let mut load = None;
    for (index, count, explicit) in ordered {
        let (Some(output), Some(slot)) = (placement.outputs.get(index), plan.get_mut(index)) else {
            continue;
        };
        if count == 0 || !output.is_alloc() {
            continue;
        }
        let key = (
            explicit,
            if explicit.is_some() {
                0
            } else {
                output.flags & mask
            },
        );
        // An intervening output can start a new permission run without
        // itself taking any padding.
        if explicit.is_none() && load != Some(key) {
            load = None;
        }
        if !output.name.starts_with(b".text")
            && !matches!(
                output.name,
                b".bss"
                    | b".data"
                    | b".data.rel.ro"
                    | b".lbss"
                    | b".ldata"
                    | b".lrodata"
                    | b".ltext"
                    | b".rodata"
            )
        {
            continue;
        }
        if load != Some(key) {
            slot.leading = u64::from(random.next()).checked_rem(page).unwrap_or(0);
            load = Some(key);
        }
        slot.extra = BitSet::new(count);
        for i in 0..count {
            if random.next() & 15 == 0 {
                slot.extra.insert(i);
            }
        }
    }
    plan
}

/// Standard 32-bit MT19937 for lld-compatible, platform-independent seeds.
/// Generate one state word at a time so short lists need no full twist.
struct Mt19937 {
    state: [u32; 624],
    at: usize,
}

impl Mt19937 {
    fn new(seed: u32) -> Self {
        let mut prev = seed;
        let mut state = [0u32; 624];
        state[0] = seed;
        for (i, word) in state.iter_mut().enumerate().skip(1) {
            prev = (prev ^ (prev >> 30))
                .wrapping_mul(1812433253)
                .wrapping_add(i as u32);
            *word = prev;
        }
        Self { state, at: 0 }
    }

    fn next(&mut self) -> u32 {
        let i = self.at;
        self.at = i.wrapping_add(1) % 624;
        let pair = (self.state[i] & 0x8000_0000) | (self.state[self.at] & 0x7fff_ffff);
        let twist = if pair & 1 != 0 { 0x9908_b0df } else { 0 };
        let mut x = self.state[i.wrapping_add(397) % 624] ^ (pair >> 1) ^ twist;
        self.state[i] = x;
        x ^= x >> 11;
        x ^= (x << 7) & 0x9d2c_5680;
        x ^= (x << 15) & 0xefc6_0000;
        x ^ (x >> 18)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_generator_sequence() {
        let mut rng = Mt19937::new(5489);
        assert_eq!(rng.next(), 3_499_211_612);
        assert_eq!(rng.next(), 581_869_302);
        for _ in 2..9999 {
            rng.next();
        }
        assert_eq!(rng.next(), 4_123_659_995);
    }

    #[test]
    fn only_selected_items_move() {
        let mut items = [0, 1, 2, 3, 4, 5];
        permute(&mut items, &[1, 2, 4], u32::MAX);
        assert_eq!(items, [0, 4, 2, 3, 1, 5]);
        permute(&mut items, &[], 42);
        permute(&mut items, &[1], 42);
        assert_eq!(items, [0, 4, 2, 3, 1, 5]);
    }
}
