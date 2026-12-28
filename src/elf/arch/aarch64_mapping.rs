//! Symbols for the code qld generates itself on AArch64.
//!
//! Range-extension thunks and Cortex-A53 erratum patches
//! ([`super::thunk`], [`super::aarch64_errata`]) are code no input
//! describes, so qld marks each with a `$x` mapping symbol, as GNU ld and
//! lld do, and names each patch:
//!
//! - an 843419 patch is `__CortexA53843419_<ADDR>`, lld's name, where
//!   `<ADDR>` is the address of the instruction it replaces in upper-case
//!   hexadecimal (qld's 843419 fix is lld's);
//! - an 835769 patch is `__erratum_835769_veneer_<N>`, GNU ld's name, where
//!   `<N>` counts the 835769 patches in address order (the fix is GNU ld's;
//!   lld has none).
//!
//! Both are `STT_FUNC` locals of the patch's size, 8 bytes.
//!
//! The symbols use the plumbing 32-bit Arm's mapping symbols use
//! ([`super::arm::mapping`]): layout counts them while it sizes `.symtab`
//! and `.strtab`, and gives them addresses afterwards. An 843419 name
//! depends on an address layout has not assigned yet when it sizes
//! `.strtab`, so every patch name gets a slot of [`NAME_SLOT`] bytes, the
//! longest a name can be, and the names are padded with NULs.

#![deny(clippy::arithmetic_side_effects)]

use crate::arch::aarch64::ERRATUM_PATCH_SIZE;
use crate::elf::read::consts::STT_FUNC;

use super::aarch64_errata::Erratum;
use super::arm::mapping::Mapping;
use super::thunk::Thunks;

/// The mapping symbol's name, at the start of the block of names.
const X: &[u8] = b"$x\0";

/// What an 843419 patch's name starts with (lld).
const PREFIX_843419: &str = "__CortexA53843419_";

/// What an 835769 patch's name starts with (GNU ld).
const PREFIX_835769: &str = "__erratum_835769_veneer_";

/// The bytes of `.strtab` reserved for one patch name: the longer prefix,
/// the most digits either number has, and the terminator.
pub const NAME_SLOT: usize = 40;

/// Offset in the block of names of the name of patch `index`.
fn slot(index: usize) -> usize {
    index.saturating_mul(NAME_SLOT).saturating_add(X.len())
}

/// The size of the block of names for `thunks`: it depends only on how
/// many patches there are, so layout can reserve it before addresses.
#[must_use]
pub fn names_len(thunks: &Thunks) -> usize {
    slot(thunks.patches.len())
}

/// The block of names the symbols of `thunks` point into: `$x`, then one
/// [`NAME_SLOT`] per patch, in the order of [`Thunks::patches`].
#[must_use]
pub fn names(thunks: &Thunks) -> Vec<u8> {
    let mut out = vec![0u8; names_len(thunks)];
    if let Some(head) = out.get_mut(..X.len()) {
        head.copy_from_slice(X);
    }
    let mut veneers = 0u32;
    for (index, patch) in thunks.patches.iter().enumerate() {
        let name = match patch.site.erratum {
            Erratum::E843419 => format!("{PREFIX_843419}{:X}", patch.site.address),
            Erratum::E835769 => {
                let name = format!("{PREFIX_835769}{veneers}");
                veneers = veneers.saturating_add(1);
                name
            }
        };
        let at = slot(index);
        // Always shorter than its slot, which leaves the terminator.
        if let Some(room) = out.get_mut(at..at.saturating_add(name.len())) {
            room.copy_from_slice(name.as_bytes());
        }
    }
    out
}

/// The symbols of `thunks`, sorted: a `$x` for every thunk and every
/// patch, and each patch's name.
///
/// `pool` gives the address and section header index of the output
/// section holding a thunk or a patch (`None` when that section was
/// dropped). Layout passes zero addresses while it is only counting.
#[must_use]
pub fn symbols(thunks: &Thunks, pool: &dyn Fn(u32) -> Option<(u64, u16)>) -> Vec<Mapping> {
    let mut out = Vec::new();
    for entry in &thunks.entries {
        if let Some((base, shndx)) = pool(entry.output) {
            out.push(Mapping::mark(shndx, base.saturating_add(entry.offset), 0));
        }
    }
    for (index, patch) in thunks.patches.iter().enumerate() {
        let Some((base, shndx)) = pool(patch.site.output) else {
            continue;
        };
        let address = base.saturating_add(patch.offset);
        out.push(Mapping::mark(shndx, address, 0));
        out.push(Mapping {
            shndx,
            address,
            name: u32::try_from(slot(index)).unwrap_or(0),
            kind: STT_FUNC,
            size: ERRATUM_PATCH_SIZE,
        });
    }
    out.sort_unstable();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::arch::aarch64_errata::Site;
    use crate::ids::SectionId;

    fn table() -> Thunks {
        let site = |address, erratum| Site {
            output: 1,
            address,
            section: SectionId::new(0),
            offset: address,
            erratum,
        };
        Thunks::build(vec![(1, 0, 0x8000_0000)], &|_, _| 0x100).with_patches(
            vec![
                site(0x1ab000, Erratum::E843419),
                site(0x1ab010, Erratum::E835769),
                site(0xffff_ffff_ffff_fffc, Erratum::E843419),
                site(0x1ab020, Erratum::E835769),
            ],
            &|_| 0,
            &|_, _| 0x100,
        )
    }

    fn name_at(names: &[u8], offset: u32) -> &[u8] {
        let rest = &names[offset as usize..];
        &rest[..rest.iter().position(|&b| b == 0).unwrap()]
    }

    #[test]
    fn every_name_fits_its_slot() {
        let longest_843419 = PREFIX_843419.len() + 16;
        let longest_835769 = PREFIX_835769.len() + u32::MAX.to_string().len();
        assert!(longest_843419 < NAME_SLOT);
        assert!(longest_835769 < NAME_SLOT);
    }

    #[test]
    fn patches_are_named_as_lld_and_gnu_ld_name_them() {
        let thunks = table();
        let names = names(&thunks);
        assert_eq!(names.len(), names_len(&thunks));
        let symbols = symbols(&thunks, &|_| Some((0x40_0000, 3)));
        // One `$x` per thunk and per patch, and one name per patch.
        assert_eq!(symbols.len(), 1 + 2 * 4);
        let mut named: Vec<(u64, String)> = symbols
            .iter()
            .filter(|s| s.kind == STT_FUNC)
            .map(|s| {
                assert_eq!(s.size, ERRATUM_PATCH_SIZE);
                assert_eq!(s.shndx, 3);
                let name = String::from_utf8(name_at(&names, s.name).to_vec()).unwrap();
                (s.address, name)
            })
            .collect();
        named.sort();
        let names_only: Vec<&str> = named.iter().map(|(_, name)| name.as_str()).collect();
        // Patches follow the pool's one thunk, in site order.
        assert_eq!(
            names_only,
            [
                "__CortexA53843419_1AB000",
                "__erratum_835769_veneer_0",
                "__erratum_835769_veneer_1",
                "__CortexA53843419_FFFFFFFFFFFFFFFC",
            ]
        );
        let marks: Vec<&Mapping> = symbols.iter().filter(|s| s.kind != STT_FUNC).collect();
        assert_eq!(marks.len(), 5);
        assert!(marks.iter().all(|s| name_at(&names, s.name) == b"$x"));
        // Every patch has a `$x` at its own address.
        for (address, _) in &named {
            assert!(marks.iter().any(|s| s.address == *address));
        }
    }

    #[test]
    fn counting_and_writing_agree() {
        let thunks = table();
        let counted = symbols(&thunks, &|_| Some((0, 0)));
        let written = symbols(&thunks, &|_| Some((0x40_0000, 3)));
        assert_eq!(counted.len(), written.len());
        assert!(written.windows(2).all(|w| w[0] <= w[1]));
        assert!(symbols(&thunks, &|_| None).is_empty());
        assert!(symbols(&Thunks::default(), &|_| Some((0, 0))).is_empty());
    }
}
