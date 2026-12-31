//! Cortex-A8 erratum 657417 (`--fix-cortex-a8`).
//!
//! A Cortex-A8 may branch to the wrong address at a 32-bit Thumb branch
//! whose two halfwords are in different 4 KiB pages, when it goes to the
//! first of the two pages and follows a 32-bit instruction that is not a
//! branch. As GNU ld does, qld sends such a branch through a stub in
//! another page, which branches to where it went. The stubs are thunks
//! ([`super::special_key`], [`super::thunk_use`]) in the first pool after
//! the branch, and other thunks such a branch goes through are put there
//! too: one in its own page would have the same problem.
//!
//! The branches are found in the input's code, which the mapping symbols
//! tell from its data, whether or not they have a relocation
//! ([`sites`]). Planning and the writer both look for them there; the
//! writer then rewrites the relocated branch.

#![deny(clippy::arithmetic_side_effects)]

use crate::arch::arm::{Content, ThumbBranch, scan_cortex_a8};

use super::be8::CodeMap;
use super::{Order, ThunkUse, special_key};

/// A branch the erratum may concern, before looking at where it goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Site {
    /// Its offset in the input section.
    pub offset: u64,
    /// The instruction, as the input has it.
    pub insn: u32,
    /// The instruction before it is a 32-bit branch too. The erratum then
    /// does not apply, unless relocation makes a `nop` of that branch.
    pub after_branch: bool,
}

/// The branches in section `section` of file `file`, which starts at
/// address `base` and has the contents `data`, that the erratum may
/// concern, in order.
#[must_use]
pub fn sites(
    code: &CodeMap,
    file: usize,
    section: u32,
    data: &[u8],
    order: Order,
    base: u64,
) -> Vec<Site> {
    let mut found = Vec::new();
    let mut marks = code.marks(file, section).peekable();
    while let Some((start, content)) = marks.next() {
        if content != Content::Thumb {
            continue;
        }
        let end = marks.peek().map_or(data.len(), |&(next, _)| {
            usize::try_from(next).unwrap_or(usize::MAX)
        });
        let Ok(start) = usize::try_from(start) else {
            continue;
        };
        scan_cortex_a8(
            data,
            order,
            base,
            start,
            end,
            &mut |offset, insn, after_branch| {
                found.push(Site {
                    offset: offset as u64,
                    insn,
                    after_branch,
                });
            },
        );
    }
    found
}

/// Whether an instruction at `place` spans two pages, which is where a
/// branch must not go through a thunk of its own page.
#[must_use]
pub fn spans_pages(place: u64) -> bool {
    place & 0xfff == 0xffe
}

/// The key of the stub for a `branch` at `place` to `target`, or `None`
/// when it does not go to its own page. `code` is the byte order of the
/// output's code.
#[must_use]
pub fn stub_key(branch: ThumbBranch, place: u64, target: u64, code: Order) -> Option<u64> {
    if (place ^ target) & 0xffff_f000 != 0 {
        return None;
    }
    let (target, kind) = match branch {
        ThumbBranch::Jump | ThumbBranch::Call => (target | 1, ThunkUse::Jump),
        ThumbBranch::CallArm => (target & !3, ThunkUse::ArmJump),
        // The stub also branches back past the branch, whose address the
        // page of the target gives.
        ThumbBranch::Conditional(condition) => (target | 1, ThunkUse::Conditional(condition)),
    };
    Some(special_key(target, kind, code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_branch_to_its_own_page_gets_a_stub() {
        let order = Order::Little;
        assert_eq!(
            stub_key(ThumbBranch::Jump, 0x8ffe, 0x9002, order),
            None,
            "the second page"
        );
        let key = stub_key(ThumbBranch::Call, 0x8ffe, 0x8010, order).unwrap();
        assert_eq!(super::super::thunk_use(key), ThunkUse::Jump);
        assert_eq!(key & 0xffff_ffff, 0x8011);
        let key = stub_key(ThumbBranch::Conditional(3), 0x8ffe, 0x8010, order).unwrap();
        assert_eq!(super::super::thunk_use(key), ThunkUse::Conditional(3));
        assert!(spans_pages(0x8ffe) && !spans_pages(0x8ffc));
    }
}
