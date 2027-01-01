//! Apply successive input-section shuffles before any explicit ordering.
//! Only the ordering keys change. Placement, section IDs, archive order
//! and symbol resolution stay independent of the seed.

#![deny(clippy::arithmetic_side_effects)]

use crate::debug::tombstone::Glob;
use crate::elf::object::SectionKind;
use crate::elf::read::ElfFormat;
use crate::elf::read::consts::SHF_LINK_ORDER;
use crate::elf::refs::Refs;
use crate::error::{Error, Result};
use crate::ids::SectionId;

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
