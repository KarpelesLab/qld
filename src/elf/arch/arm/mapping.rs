//! Mapping symbols for the code qld generates itself.
//!
//! The Arm ABI marks every run of A32 code with `$a`, of Thumb code with
//! `$t` and of data inside a code section with `$d`; a disassembler that
//! finds none decodes in whatever state the previous run left. Input
//! mapping symbols are ordinary locals and are kept as they are, but the
//! PLT and the thunk pools are qld's own code, so qld marks them too, as
//! GNU ld and lld do.
//!
//! The three names live in one nine-byte block at the end of `.strtab`
//! ([`NAMES`]) that every mapping symbol points into. [`symbols`] is
//! called twice for a link: once while layout is sizing the trailers,
//! only to count the symbols, and once with the addresses layout assigned,
//! to write them. Both calls see the same sections and the same thunks,
//! so the counts agree.

#![deny(clippy::arithmetic_side_effects)]

use crate::arch::arm::{THUNK_SIZE, ThunkForm};
use crate::elf::arch::thunk::Thunks;

use super::errata::Moved;
use super::{PLT_HEADER_SIZE, ThunkUse, thunk_use};

/// The names every mapping symbol qld writes points into, in one block.
pub const NAMES: &[u8] = b"$a\0$t\0$d\0";

/// Offset of `$a` in [`NAMES`].
pub const A: u32 = 0;
/// Offset of `$t` in [`NAMES`].
pub const T: u32 = 3;
/// Offset of `$d` in [`NAMES`].
pub const D: u32 = 6;

/// What the mapping symbol named at offset `name` of [`NAMES`] starts.
#[must_use]
pub fn content(name: u32) -> crate::arch::arm::Content {
    use crate::arch::arm::Content;
    match name {
        A => Content::Arm,
        T => Content::Thumb,
        _ => Content::Data,
    }
}

/// One local symbol for generated code. Arm's are all mapping symbols:
/// `STT_NOTYPE` and of size 0. AArch64 also names its erratum patches
/// ([`crate::elf::arch::aarch64_mapping`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mapping {
    /// Header index of the section it marks.
    pub shndx: u16,
    /// The address it marks (never with the Thumb bit set).
    pub address: u64,
    /// Offset of its name in the link's block of names ([`NAMES`] on Arm).
    pub name: u32,
    /// Its symbol type (`STT_NOTYPE` for a mapping symbol).
    pub kind: u8,
    /// Its size (0 for a mapping symbol).
    pub size: u64,
}

impl Mapping {
    /// A mapping symbol: `STT_NOTYPE`, size 0.
    #[must_use]
    pub fn mark(shndx: u16, address: u64, name: u32) -> Self {
        Self {
            shndx,
            address,
            name,
            kind: crate::elf::read::consts::STT_NOTYPE,
            size: 0,
        }
    }
}

/// The marks of a `.plt` that starts at offset 0, in a `dynamic` output.
///
/// The lazy header is four A32 instructions and the word they load the
/// `.got.plt` offset from; the entries after it are A32 throughout. A
/// static executable's `.plt` holds only IFUNC stubs, which are A32 too,
/// so one `$a` covers it.
#[must_use]
pub fn plt(dynamic: bool) -> &'static [(u64, u32)] {
    if dynamic {
        &[(0, A), (16, D), (PLT_HEADER_SIZE, A)]
    } else {
        &[(0, A)]
    }
}

/// The marks of the thunk of key `key` at offset 0: its instruction sets,
/// and `$d` for its literal or for the zeros after its instructions.
pub fn thunk(key: u64) -> impl Iterator<Item = (u64, u32)> {
    let one = |a| [Some((0, a)), None, None];
    let two = |a, at, b| [Some((0, a)), (at < THUNK_SIZE).then_some((at, b)), None];
    let marks = match thunk_use(key) {
        ThunkUse::Branch(kind) => match (kind.form, kind.thumb, kind.pic) {
            // `movw`, `movt`, an `add` in the position-independent forms,
            // and the `bx`, which is two bytes in Thumb.
            (ThunkForm::MovwMovt, false, false) => two(A, 12, D),
            (ThunkForm::MovwMovt, false, true) => one(A),
            (ThunkForm::MovwMovt, true, false) => two(T, 10, D),
            (ThunkForm::MovwMovt, true, true) => two(T, 12, D),
            (ThunkForm::Literal, thumb, _) => {
                let literal = kind.literal().map(|at| (at, D));
                if thumb {
                    // `bx pc` changes state after four bytes.
                    [Some((0, T)), Some((4, A)), literal]
                } else {
                    [Some((0, A)), literal, None]
                }
            }
            (ThunkForm::ThumbLiteral, ..) => two(T, 12, D),
        },
        ThunkUse::TlsTrampoline => two(A, 12, D),
        ThunkUse::ThumbTlsTrampoline => two(T, 4, A),
        ThunkUse::Jump => one(T),
        ThunkUse::ArmJump | ThunkUse::Bx(_) | ThunkUse::Moved(Moved::Vfp, _) => one(A),
        ThunkUse::Moved(Moved::Load | Moved::VfpLoad, _) => one(T),
        ThunkUse::Conditional(_) => two(T, 10, D),
    };
    marks.into_iter().flatten()
}

/// The mapping symbols of a link, sorted.
///
/// `plt_at` is the address and section header index of `.plt` when the
/// link has one, and `pool` gives them for the output section holding a
/// thunk (`None` when that section was dropped). Layout passes zero
/// addresses while it is only counting.
#[must_use]
pub fn symbols(
    plt_at: Option<(u64, u16)>,
    dynamic: bool,
    thunks: &Thunks,
    pool: &dyn Fn(u32) -> Option<(u64, u16)>,
) -> Vec<Mapping> {
    let mut out = Vec::new();
    if let Some((address, shndx)) = plt_at {
        for &(offset, name) in plt(dynamic) {
            out.push(Mapping::mark(shndx, address.saturating_add(offset), name));
        }
    }
    for entry in &thunks.entries {
        let Some((base, shndx)) = pool(entry.output) else {
            continue;
        };
        let start = base.saturating_add(entry.offset);
        for (offset, name) in thunk(entry.target) {
            out.push(Mapping::mark(shndx, start.saturating_add(offset), name));
        }
    }
    out.sort_unstable();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::arm::ThunkKind;
    use crate::elf::arch::Arch;
    use crate::elf::arch::arm::{Order, thunk_key};

    fn key(destination: u64, thumb: bool, pic: bool) -> u64 {
        let kind = ThunkKind {
            thumb,
            pic,
            form: ThunkForm::MovwMovt,
        };
        thunk_key(destination, kind, Order::Little, Order::Little)
    }

    fn thunks(keys: &[u64]) -> Thunks {
        let needed = keys.iter().map(|&key| (0u32, 0u32, key)).collect();
        Thunks::build_for(Arch::Arm, needed, &|_, _| 0x100)
    }

    #[test]
    fn names_hold_the_three_marks() {
        assert_eq!(NAMES.len(), 9);
        assert_eq!(NAMES.get(A as usize..A as usize + 2), Some(&b"$a"[..]));
        assert_eq!(NAMES.get(T as usize..T as usize + 2), Some(&b"$t"[..]));
        assert_eq!(NAMES.get(D as usize..D as usize + 2), Some(&b"$d"[..]));
    }

    #[test]
    fn a_thunk_is_marked_with_its_state_and_its_padding() {
        let marks: Vec<_> = thunk(key(0x2_0000, false, false)).collect();
        assert_eq!(marks, [(0, A), (12, D)]);
        let marks: Vec<_> = thunk(key(0x2_0000, false, true)).collect();
        assert_eq!(marks, [(0, A)]);
        let marks: Vec<_> = thunk(key(0x2_0001, true, false)).collect();
        assert_eq!(marks, [(0, T), (10, D)]);
        let marks: Vec<_> = thunk(key(0x2_0001, true, true)).collect();
        assert_eq!(marks, [(0, T), (12, D)]);
        let trampoline = crate::elf::arch::arm::tls_trampoline_key(false, false, Order::Big);
        assert_eq!(thunk(trampoline).collect::<Vec<_>>(), [(0, A), (12, D)]);
    }

    #[test]
    fn the_plt_header_and_its_word_are_marked() {
        let table = thunks(&[]);
        let header = symbols(Some((0x1000, 2)), true, &table, &|_| None);
        assert_eq!(
            header,
            [
                Mapping::mark(2, 0x1000, A),
                Mapping::mark(2, 0x1010, D),
                Mapping::mark(2, 0x1014, A),
            ]
        );
        let stubs = symbols(Some((0x1000, 2)), false, &table, &|_| None);
        assert_eq!(stubs.len(), 1);
    }

    #[test]
    fn counting_and_writing_agree() {
        let table = thunks(&[key(0x2_0000, false, false), key(0x2_0001, true, true)]);
        let counted = symbols(Some((0, 0)), true, &table, &|_| Some((0, 0)));
        let written = symbols(Some((0x1000, 2)), true, &table, &|_| Some((0x8000, 1)));
        assert_eq!(counted.len(), written.len());
        assert_eq!(written.len(), 3 + 2 + 2);
        // Sorted by section, then address.
        assert!(written.windows(2).all(|w| w[0] < w[1]));
        // A dropped output section has no pool.
        assert_eq!(symbols(None, true, &table, &|_| None).len(), 0);
    }
}
