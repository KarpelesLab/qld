//! Which memory a hunk is loaded into: `MEMF_*` attributes from section
//! names and `--hunkattr`.
//!
//! An Amiga has chip memory, which the custom chips can address, and may
//! have fast memory, which they cannot. AmigaDOS allocates each hunk with
//! the attribute its header entry holds. ELF has no section flag for it, so
//! ELF objects carry the attribute in the section name:
//!
//! - `<name>.MEMF_CHIP`, `<name>.MEMF_FAST`, `<name>.MEMF_LOCAL` and
//!   `<name>.MEMF_KICK`, the suffixes `elf2hunk` reads, plus
//!   `<name>.MEMF_0x<hex>` for any other mask. Several may follow each
//!   other. The Hunk reader ([`super::object`]) uses them too, for a hunk
//!   whose attribute its name does not tell.
//! - `text_c`, `code_c`, `data_c`, `bss_c` and the `_f` forms, named after
//!   vasm's directives, and `_chip`/`_fast` or `chip`/`fast` after the same
//!   stems (`.data_chip`, `.datachip`), all with or without a leading dot
//!   and in any case. (`.data.chip` is not one: it is what `-fdata-sections`
//!   calls the section of a variable named `chip`.)
//!
//! `--hunkattr SECTION=MASK`, vlink's `-hunkattr`, overrides the names.

#![deny(clippy::arithmetic_side_effects)]

use super::format::MemFlags;

/// `MEMF_PUBLIC`: any memory, which is what no attribute asks for.
pub const MEMF_PUBLIC: u32 = 1;
/// `MEMF_CHIP`: memory the custom chips can address.
pub const MEMF_CHIP: u32 = 1 << 1;
/// `MEMF_FAST`: memory they cannot.
pub const MEMF_FAST: u32 = 1 << 2;
/// `MEMF_LOCAL`: memory that survives a reset.
pub const MEMF_LOCAL: u32 = 1 << 8;
/// `MEMF_KICK`: memory that can hold a kickstart.
pub const MEMF_KICK: u32 = 1 << 10;

/// The attribute a `MEMF_*` mask is stored as. `MEMF_PUBLIC` adds nothing
/// to the attributes that have a bit of their own.
#[must_use]
pub fn flags(mask: u32) -> MemFlags {
    match mask & !MEMF_PUBLIC {
        0 => MemFlags::Any,
        MEMF_CHIP => MemFlags::Chip,
        MEMF_FAST => MemFlags::Fast,
        _ => MemFlags::Explicit(mask),
    }
}

/// The `MEMF_*` mask of an attribute; 0 for [`MemFlags::Any`].
#[must_use]
pub fn mask(flags: MemFlags) -> u32 {
    match flags {
        MemFlags::Any => 0,
        MemFlags::Chip => MEMF_CHIP,
        MemFlags::Fast => MEMF_FAST,
        MemFlags::Explicit(mask) => mask,
    }
}

/// Splits the `.MEMF_*` suffixes off a section name: the bare name and the
/// mask they stand for.
#[must_use]
pub fn split_suffix(name: &[u8]) -> (&[u8], u32) {
    let mut bare = name;
    let mut mask = 0u32;
    while let Some(at) = bare.iter().rposition(|&b| b == b'.') {
        let (Some(rest), Some(suffix)) = (bare.get(..at), bare.get(at.saturating_add(1)..)) else {
            break;
        };
        mask |= match suffix {
            b"MEMF_CHIP" => MEMF_CHIP,
            b"MEMF_FAST" => MEMF_FAST,
            b"MEMF_LOCAL" => MEMF_LOCAL,
            b"MEMF_KICK" => MEMF_KICK,
            b"MEMF_PUBLIC" => MEMF_PUBLIC,
            _ => {
                let hex = suffix
                    .strip_prefix(b"MEMF_0x")
                    .and_then(|hex| std::str::from_utf8(hex).ok())
                    .and_then(|hex| u32::from_str_radix(hex, 16).ok());
                let Some(value) = hex else { break };
                value
            }
        };
        bare = rest;
    }
    (bare, mask)
}

/// `name` with the suffix that makes [`of_name`] answer `mask`, unless it
/// does already.
#[must_use]
pub fn with_suffix(name: &[u8], mask: u32) -> Vec<u8> {
    let mut out = name.to_vec();
    if of_name(name) == mask || flags(mask) == MemFlags::Any {
        return out;
    }
    match mask {
        MEMF_CHIP => out.extend_from_slice(b".MEMF_CHIP"),
        MEMF_FAST => out.extend_from_slice(b".MEMF_FAST"),
        mask => out.extend_from_slice(format!(".MEMF_0x{mask:x}").as_bytes()),
    }
    out
}

/// The `MEMF_*` mask section name `name` asks for; 0 when it asks for
/// nothing.
#[must_use]
pub fn of_name(name: &[u8]) -> u32 {
    let (bare, mask) = split_suffix(name);
    if mask != 0 {
        return mask;
    }
    let bare = bare.strip_prefix(b".").unwrap_or(bare);
    for stem in [b"text".as_slice(), b"code", b"data", b"bss", b"rodata"] {
        let Some((head, tail)) = bare.split_at_checked(stem.len()) else {
            continue;
        };
        if !head.eq_ignore_ascii_case(stem) {
            continue;
        }
        let is = |names: [&[u8]; 3]| names.iter().any(|n| tail.eq_ignore_ascii_case(n));
        if is([b"_c", b"_chip", b"chip"]) {
            return MEMF_CHIP;
        }
        if is([b"_f", b"_fast", b"fast"]) {
            return MEMF_FAST;
        }
    }
    0
}

/// The mask for section `name`: the last `--hunkattr` that names it, with
/// or without its `.MEMF_*` suffix, else what the name asks for.
#[must_use]
pub fn of_section(name: &[u8], overrides: &[(String, u32)]) -> u32 {
    let (bare, _) = split_suffix(name);
    overrides
        .iter()
        .rev()
        .find(|(section, _)| section.as_bytes() == name || section.as_bytes() == bare)
        .map_or_else(|| of_name(name), |&(_, mask)| mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_ask_for_memory() {
        for (name, mask) in [
            (".data", 0),
            (".data.chip", 0),
            (".data_c", MEMF_CHIP),
            ("DATA_C", MEMF_CHIP),
            (".bss_chip", MEMF_CHIP),
            (".datachip", MEMF_CHIP),
            ("code_f", MEMF_FAST),
            (".text_fast", MEMF_FAST),
            (".INCBIN.MEMF_CHIP", MEMF_CHIP),
            (".data.MEMF_FAST", MEMF_FAST),
            (".data.MEMF_CHIP.MEMF_LOCAL", MEMF_CHIP | MEMF_LOCAL),
            ("x.MEMF_0x80000", 0x8_0000),
            ("x.MEMF_0xzz", 0),
            ("x.MEMF_", 0),
            ("", 0),
            (".", 0),
        ] {
            assert_eq!(of_name(name.as_bytes()), mask, "{name}");
        }
    }

    #[test]
    fn suffixes_round_trip() {
        assert_eq!(with_suffix(b"DATA", 0), b"DATA");
        assert_eq!(with_suffix(b"DATA", MEMF_PUBLIC), b"DATA");
        assert_eq!(with_suffix(b".data_c", MEMF_CHIP), b".data_c");
        for mask in [MEMF_CHIP, MEMF_FAST, MEMF_KICK, MEMF_CHIP | MEMF_PUBLIC] {
            let name = with_suffix(b"gfx", mask);
            assert_eq!(split_suffix(&name), (b"gfx".as_slice(), mask));
        }
    }

    #[test]
    fn options_override_names() {
        let overrides = [
            ("DATA".to_owned(), 2),
            (".data_c".to_owned(), 0),
            ("DATA".to_owned(), 4),
        ];
        assert_eq!(of_section(b"DATA", &overrides), 4);
        assert_eq!(of_section(b"DATA.MEMF_CHIP", &overrides), 4);
        assert_eq!(of_section(b".data_c", &overrides), 0);
        assert_eq!(of_section(b".bss_c", &overrides), 2);
    }

    #[test]
    fn masks_map_to_header_bits() {
        assert_eq!(flags(0), MemFlags::Any);
        assert_eq!(flags(MEMF_PUBLIC), MemFlags::Any);
        assert_eq!(flags(3), MemFlags::Chip);
        assert_eq!(flags(5), MemFlags::Fast);
        assert_eq!(flags(MEMF_KICK), MemFlags::Explicit(MEMF_KICK));
    }
}
