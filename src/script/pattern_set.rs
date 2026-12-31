//! Match byte strings against repeated symbol or section options.

#![deny(clippy::arithmetic_side_effects)]

use super::Pattern;
use hashbrown::HashSet;

/// Index exact names once per request. Preserve the script pattern
/// matcher's treatment of escapes, character classes and wildcards.
#[derive(Default)]
pub(crate) struct PatternSet {
    exact: HashSet<Vec<u8>>,
    other: Vec<Pattern>,
}

impl PatternSet {
    pub(crate) fn sections(patterns: &[String]) -> Self {
        Self::new(patterns, Pattern::section)
    }

    pub(crate) fn files(patterns: &[String]) -> Self {
        Self::new(patterns, Pattern::file)
    }

    fn new(patterns: &[String], compile: fn(&[u8]) -> Pattern) -> Self {
        let mut selectors = Self::default();
        for text in patterns {
            let pattern = compile(text.as_bytes());
            if pattern.matches_everything() {
                return Self {
                    exact: HashSet::new(),
                    other: vec![pattern],
                };
            }
            if pattern.is_literal() {
                selectors.exact.insert(pattern.as_bytes().to_vec());
            } else {
                selectors.other.push(pattern);
            }
        }
        selectors
    }

    pub(crate) fn matches(&self, name: &[u8]) -> bool {
        (!self.exact.is_empty() && self.exact.contains(name))
            || self.other.iter().any(|pattern| pattern.matches(name))
    }
}
