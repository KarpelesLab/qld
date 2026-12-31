//! `-m <emulation>` names and the targets they select.

use super::options::PeHybrid;
use crate::target::{
    Architecture, BinaryFormat, Endianness, OperatingSystem, PointerWidth, Target,
};

const fn target(
    format: BinaryFormat,
    arch: Architecture,
    endian: Endianness,
    pointer_width: PointerWidth,
    os: OperatingSystem,
) -> Target {
    Target {
        format,
        arch,
        endian,
        pointer_width,
        os,
    }
}

use Architecture as A;
use BinaryFormat::{Elf, Pe};
use Endianness::{Big, Little};
use OperatingSystem::{Linux, None as Bare, Windows};
use PointerWidth::{Bits32, Bits64};

/// Every emulation qld accepts, with the target it selects.
///
/// Names follow GNU ld (`ld -V` lists them); lld accepts the same spellings.
#[rustfmt::skip]
pub const EMULATIONS: &[(&str, Target)] = &[
    ("elf_x86_64",         target(Elf, A::X86_64, Little, Bits64, Linux)),
    ("elf32_x86_64",       target(Elf, A::X86_64X32, Little, Bits32, Linux)),
    ("elf_i386",           target(Elf, A::X86, Little, Bits32, Linux)),
    ("elf_iamcu",          target(Elf, A::X86, Little, Bits32, Bare)),
    ("aarch64linux",       target(Elf, A::Aarch64, Little, Bits64, Linux)),
    ("aarch64linuxb",      target(Elf, A::Aarch64, Big, Bits64, Linux)),
    ("aarch64elf",         target(Elf, A::Aarch64, Little, Bits64, Bare)),
    ("aarch64elfb",        target(Elf, A::Aarch64, Big, Bits64, Bare)),
    ("armelf_linux_eabi",  target(Elf, A::Arm, Little, Bits32, Linux)),
    ("armelfb_linux_eabi", target(Elf, A::Arm, Big, Bits32, Linux)),
    ("armelf",             target(Elf, A::Arm, Little, Bits32, Bare)),
    ("armelfb",            target(Elf, A::Arm, Big, Bits32, Bare)),
    ("elf64lriscv",        target(Elf, A::Riscv64, Little, Bits64, Linux)),
    ("elf64lriscv_lp64",   target(Elf, A::Riscv64, Little, Bits64, Linux)),
    ("elf64lriscv_lp64f",  target(Elf, A::Riscv64, Little, Bits64, Linux)),
    ("elf64briscv",        target(Elf, A::Riscv64, Big, Bits64, Linux)),
    ("elf32lriscv",        target(Elf, A::Riscv32, Little, Bits32, Linux)),
    ("elf32lriscv_ilp32",  target(Elf, A::Riscv32, Little, Bits32, Linux)),
    ("elf32lriscv_ilp32f", target(Elf, A::Riscv32, Little, Bits32, Linux)),
    ("elf32briscv",        target(Elf, A::Riscv32, Big, Bits32, Linux)),
    ("elf64lppc",          target(Elf, A::PowerPc64, Little, Bits64, Linux)),
    ("elf64ppc",           target(Elf, A::PowerPc64, Big, Bits64, Linux)),
    ("elf64loongarch",     target(Elf, A::LoongArch64, Little, Bits64, Linux)),
    ("elf64_s390",         target(Elf, A::S390x, Big, Bits64, Linux)),
    ("m68kelf",            target(Elf, A::M68k, Big, Bits32, Linux)),
    ("i386pep",            target(Pe, A::X86_64, Little, Bits64, Windows)),
    ("i386pe",             target(Pe, A::X86, Little, Bits32, Windows)),
    ("arm64pe",            target(Pe, A::Aarch64, Little, Bits64, Windows)),
    ("arm64ecpe",          target(Pe, A::Aarch64, Little, Bits64, Windows)),
    ("arm64xpe",           target(Pe, A::Aarch64, Little, Bits64, Windows)),
    ("thumb2pe",           target(Pe, A::Arm, Little, Bits32, Windows)),
];

/// Looks up an emulation name.
#[must_use]
pub fn lookup(name: &str) -> Option<Target> {
    EMULATIONS
        .iter()
        .find(|(candidate, _)| *candidate == name)
        .map(|(_, target)| *target)
}

/// The hybrid image a PE emulation name selects, which its [`Target`] does
/// not tell from plain ARM64.
#[must_use]
pub fn pe_hybrid(name: &str) -> Option<PeHybrid> {
    match name {
        "arm64ecpe" => Some(PeHybrid::Arm64Ec),
        "arm64xpe" => Some(PeHybrid::Arm64X),
        _ => None,
    }
}

/// The PE emulation a `--oformat` BFD target name selects when no `-m`
/// names one: `pei-i386` and `pe-i386` are `i386pe`, `pei-x86-64` and
/// `pe-x86-64` are `i386pep`, and `pei-aarch64-little` and
/// `pe-aarch64-little` are `arm64pe`. `None` for every other name, which
/// leaves the target alone.
#[must_use]
pub fn pe_for_bfd_name(name: &str) -> Option<Target> {
    let emulation = match name {
        "pei-i386" | "pe-i386" => "i386pe",
        "pei-x86-64" | "pe-x86-64" => "i386pep",
        "pei-aarch64-little" | "pe-aarch64-little" => "arm64pe",
        _ => return None,
    };
    lookup(emulation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique() {
        for (i, (name, _)) in EMULATIONS.iter().enumerate() {
            assert!(
                EMULATIONS
                    .iter()
                    .skip(i + 1)
                    .all(|(other, _)| other != name),
                "duplicate emulation {name}"
            );
        }
    }

    #[test]
    fn common_emulations_resolve() {
        assert_eq!(lookup("elf_x86_64"), Some(Target::X86_64_LINUX));
        assert_eq!(lookup("aarch64linux"), Some(Target::AARCH64_LINUX));
        assert_eq!(lookup("i386pep").map(|t| t.format), Some(BinaryFormat::Pe));
        assert_eq!(lookup("elf_x86_64_fbsd"), None);
        assert_eq!(lookup("arm64ecpe"), lookup("arm64pe"));
        assert_eq!(pe_hybrid("arm64ecpe"), Some(PeHybrid::Arm64Ec));
        assert_eq!(pe_hybrid("arm64pe"), None);
    }

    #[test]
    fn pe_bfd_names_select_their_emulation() {
        for (name, emulation) in [
            ("pei-i386", "i386pe"),
            ("pe-i386", "i386pe"),
            ("pei-x86-64", "i386pep"),
            ("pe-x86-64", "i386pep"),
            ("pei-aarch64-little", "arm64pe"),
            ("pe-aarch64-little", "arm64pe"),
        ] {
            assert_eq!(pe_for_bfd_name(name), lookup(emulation), "{name}");
        }
        assert_eq!(pe_for_bfd_name("elf64-x86-64"), None);
        assert_eq!(pe_for_bfd_name("binary"), None);
    }
}
