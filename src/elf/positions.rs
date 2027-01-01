//! Bounded reverse indexes for sorted lists of distinct ELF symbol IDs.
//! Positions are relative to each list, so layout can still insert section
//! and mapping symbols or move the table.

#![deny(clippy::arithmetic_side_effects)]

#[derive(Debug, Default)]
pub(super) enum Positions {
    #[default]
    Search,
    Dense {
        first: u32,
        slots: Box<[u32]>,
    },
    Sparse {
        first: u32,
        // For each run of 32 IDs, the position of its first present ID
        // and the bit mask of all present IDs. Empty runs have mask zero.
        blocks: Box<[(u32, u32)]>,
    },
}

impl Positions {
    pub(super) const MIN: usize = 1024;

    pub(super) fn build<T: Copy>(sorted: &[T], key: impl Fn(T) -> u32) -> Self {
        if sorted.len() < Self::MIN {
            return Self::Search;
        }
        let (Some(&first), Some(&last)) = (sorted.first(), sorted.last()) else {
            return Self::Search;
        };
        let first = key(first);
        let span = key(last).saturating_sub(first) as usize;
        // Bound storage by eight bytes per kept symbol, regardless of
        // the number of discarded or lazy symbols in the inputs.
        if span < sorted.len().saturating_mul(2) {
            let mut slots = vec![u32::MAX; span.saturating_add(1)].into_boxed_slice();
            for (index, &symbol) in sorted.iter().enumerate() {
                if let Some(slot) = slots.get_mut(key(symbol).wrapping_sub(first) as usize) {
                    *slot = index as u32;
                }
            }
            return Self::Dense { first, slots };
        }
        let count = (span >> 5).saturating_add(1);
        if count > sorted.len() {
            return Self::Search;
        }
        let mut blocks = vec![(0, 0); count].into_boxed_slice();
        for (index, &symbol) in sorted.iter().enumerate() {
            let offset = key(symbol).wrapping_sub(first);
            if let Some((base, mask)) = blocks.get_mut((offset >> 5) as usize) {
                if *mask == 0 {
                    *base = index as u32;
                }
                *mask |= 1u32.wrapping_shl(offset);
            }
        }
        Self::Sparse { first, blocks }
    }

    #[inline]
    pub(super) fn find<T: Ord>(
        &self,
        sorted: &[T],
        symbol: T,
        key: impl Fn(T) -> u32,
    ) -> Option<usize> {
        match self {
            Self::Search => sorted.binary_search(&symbol).ok(),
            Self::Dense { first, slots } => {
                let slot = *slots.get(key(symbol).wrapping_sub(*first) as usize)?;
                (slot != u32::MAX).then_some(slot as usize)
            }
            Self::Sparse { first, blocks } => {
                let offset = key(symbol).wrapping_sub(*first);
                let &(base, mask) = blocks.get((offset >> 5) as usize)?;
                let bit = 1u32.wrapping_shl(offset);
                // The number of lower set bits is the rank within the block.
                (mask & bit != 0)
                    .then(|| base.wrapping_add((mask & bit.wrapping_sub(1)).count_ones()) as usize)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Positions;

    #[test]
    fn symbol_positions_preserve_binary_search_results() {
        for (length, step) in [
            (32, 1),
            (8192, 1),
            (2048, 2),
            (4096, 5),
            (1024, 32),
            (1024, 33),
        ] {
            let sorted: Vec<_> = (0..length)
                .map(|i: u32| 51u32.saturating_add(i.saturating_mul(step)))
                .collect();
            let positions = Positions::build(&sorted, |n| n);
            assert!(match positions {
                Positions::Search => length < Positions::MIN as u32 || step > 32,
                Positions::Dense { .. } => length >= Positions::MIN as u32 && step <= 2,
                Positions::Sparse { .. } =>
                    length >= Positions::MIN as u32 && (3..=32).contains(&step),
            });
            for value in (0..35_000).chain([u32::MAX]) {
                assert_eq!(
                    positions.find(&sorted, value, |n| n),
                    sorted.binary_search(&value).ok()
                );
            }
        }
    }

    #[test]
    fn sparse_positions_handle_full_and_empty_blocks_at_high_ids() {
        let first = u32::MAX.saturating_sub(8191);
        let sorted: Vec<u32> = (first..=u32::MAX).filter(|id| id % 128 >= 96).collect();
        let positions = Positions::build(&sorted, |n| n);
        assert!(matches!(positions, Positions::Sparse { .. }));
        for value in (first..=u32::MAX).chain([0, 31, 32]) {
            assert_eq!(
                positions.find(&sorted, value, |n| n),
                sorted.binary_search(&value).ok()
            );
        }
    }
}
