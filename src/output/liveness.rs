//! Symbol selectors for liveness diagnostics.

#![deny(clippy::arithmetic_side_effects)]

use crate::script::Pattern;
use hashbrown::HashSet;

/// Index exact names once per request. Preserve the script pattern
/// matcher's treatment of escapes, character classes and wildcards.
#[derive(Default)]
pub(crate) struct Selectors {
    exact: HashSet<Vec<u8>>,
    other: Vec<Pattern>,
}

impl Selectors {
    pub(crate) fn new(patterns: &[String]) -> Self {
        let mut selectors = Self::default();
        for text in patterns {
            let pattern = Pattern::section(text.as_bytes());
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
