//! `--enable-non-contiguous-regions`: input sections that do not fit the
//! memory region of the output section they match go to the next output
//! section that matches them.
//!
//! GNU ld decides this while it sizes sections: an input section that would
//! end past the region is taken out of the output section, `.` moves to the
//! end of the region (so nothing after it in the output section fits
//! either), and the next output section with a matching description gets it.
//!
//! Where a section is placed decides more here than its address (section
//! merging, output flags, which sections exist), so qld repeats placement
//! and everything after it instead: layout notes the sections that do not
//! fit the first output section that is too full ([`Refit::note`]) and
//! fails, the driver starts again from placement ([`Refit::advance`]), and
//! placement skips the output sections a section did not fit
//! ([`Refit::rejected`]). A section only ever moves to a later output
//! section, so this ends.
//!
//! Diagnostics of a round that is not the last are dropped.

use std::sync::{Mutex, PoisonError};

use hashbrown::HashMap;

use crate::diag::{Diagnostic, DiagnosticSink};
use crate::ids::SectionId;

type Rejected = HashMap<u32, u32, foldhash::fast::FixedState>;

/// The sections that did not fit so far, and the diagnostics of the round
/// in progress.
pub struct Refit {
    /// For each such section, by [`SectionId`]: the last output section
    /// statement it did not fit.
    rejected: Rejected,
    /// What layout found this round.
    misfits: Mutex<Vec<(SectionId, u32)>>,
    held: Mutex<Vec<Diagnostic>>,
}

impl std::fmt::Debug for Refit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Refit")
            .field("rejected", &self.rejected.len())
            .finish_non_exhaustive()
    }
}

impl Default for Refit {
    fn default() -> Self {
        Self {
            rejected: HashMap::with_hasher(foldhash::fast::FixedState::with_seed(0x7265_6669)),
            misfits: Mutex::default(),
            held: Mutex::default(),
        }
    }
}

impl Refit {
    /// The last output section statement `id` did not fit, if any.
    #[must_use]
    pub fn rejected(&self, id: SectionId) -> Option<u32> {
        self.rejected.get(&id.as_u32()).copied()
    }

    /// Notes that `sections` do not fit output section statement `output`.
    pub fn note(&self, output: u32, sections: impl IntoIterator<Item = SectionId>) {
        self.misfits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(sections.into_iter().map(|id| (id, output)));
    }

    /// Starts another round when the last one found sections that do not
    /// fit, dropping its diagnostics; `false` when it found none.
    pub fn advance(&mut self) -> bool {
        let misfits = std::mem::take(
            self.misfits
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner),
        );
        if misfits.is_empty() {
            return false;
        }
        for (id, output) in misfits {
            self.rejected.insert(id.as_u32(), output);
        }
        self.held
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        true
    }

    /// Passes the diagnostics of the last round on.
    pub fn report(&self, sink: &dyn DiagnosticSink) {
        let held = std::mem::take(&mut *self.held.lock().unwrap_or_else(PoisonError::into_inner));
        for diagnostic in held {
            sink.emit(diagnostic);
        }
    }
}

impl DiagnosticSink for Refit {
    fn emit(&self, diagnostic: Diagnostic) {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(diagnostic);
    }
}
