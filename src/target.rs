//! Target description: the format, architecture and ABI being linked for.
//!
//! A [`Target`] is what `-m` (an emulation name) selects on a GNU command
//! line; a link whose [`LinkOptions::target`](crate::LinkOptions::target)
//! is `None` takes it from its first object file.
//!
//! ```
//! use qld::target::{
//!     Architecture, BinaryFormat, Endianness, OperatingSystem, PointerWidth, Target,
//! };
//!
//! let mut options = qld::LinkOptions::new();
//! options.target = Some(Target::AARCH64_LINUX);
//!
//! // A target with no constant of its own: big-endian 64-bit PowerPC.
//! let ppc64 = Target::new(
//!     BinaryFormat::Elf,
//!     Architecture::PowerPc64,
//!     Endianness::Big,
//!     PointerWidth::Bits64,
//!     OperatingSystem::Linux,
//! );
//! assert!(ppc64.is_64bit());
//! assert_eq!(ppc64.to_string(), "PowerPc64-Linux-Elf");
//! ```

use std::fmt;

/// Container format of the output.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BinaryFormat {
    /// ELF (Linux, BSD, bare metal, …).
    Elf,
    /// PE/COFF (Windows).
    Pe,
    /// Mach-O (macOS, iOS, …).
    MachO,
    /// A flat image with no container, produced by `--oformat binary`.
    Binary,
    /// AmigaOS Hunk (`--oformat amigahunk`), the load file and object
    /// format of AmigaDOS.
    Hunk,
}

/// Processor architecture.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Architecture {
    /// x86-64 (AMD64).
    X86_64,
    /// x86-64 with 32-bit pointers (x32).
    X86_64X32,
    /// 32-bit x86.
    X86,
    /// 64-bit Arm.
    Aarch64,
    /// 32-bit Arm.
    Arm,
    /// 64-bit RISC-V.
    Riscv64,
    /// 32-bit RISC-V.
    Riscv32,
    /// 64-bit PowerPC.
    PowerPc64,
    /// 64-bit LoongArch.
    LoongArch64,
    /// IBM z/Architecture.
    S390x,
    /// Motorola 68000 series.
    M68k,
}

/// Byte order. The set is closed (a byte order is little- or big-endian;
/// mixed orders such as the PDP-11's are not linked by anyone), so a
/// `match` on it needs no wildcard arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endianness {
    /// Least significant byte first.
    Little,
    /// Most significant byte first.
    Big,
}

/// Native pointer size.
///
/// The enum is `#[non_exhaustive]`: a target with 16-bit pointers or
/// 128-bit capabilities would add a variant, so a `match` on it needs a
/// wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PointerWidth {
    /// 32-bit pointers.
    Bits32,
    /// 64-bit pointers.
    Bits64,
}

/// Operating system and ABI the output runs on.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OperatingSystem {
    /// Linux, any libc.
    Linux,
    /// Apple platforms.
    Darwin,
    /// Windows (MinGW or MSVC environment).
    Windows,
    /// No operating system: firmware, kernels, bare metal.
    None,
}

/// A complete target description.
///
/// Built with [`Target::new`] or taken from a constant such as
/// [`Target::X86_64_LINUX`]; the fields can be read and assigned, and more
/// may be added (ABI variants, for example), so a `Target` cannot be
/// written as a struct literal outside this crate.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    /// Output container format.
    pub format: BinaryFormat,
    /// Processor architecture.
    pub arch: Architecture,
    /// Byte order.
    pub endian: Endianness,
    /// Pointer size.
    pub pointer_width: PointerWidth,
    /// Operating system.
    pub os: OperatingSystem,
}

impl Target {
    /// Creates a target from its five parts.
    #[must_use]
    pub const fn new(
        format: BinaryFormat,
        arch: Architecture,
        endian: Endianness,
        pointer_width: PointerWidth,
        os: OperatingSystem,
    ) -> Self {
        Self {
            format,
            arch,
            endian,
            pointer_width,
            os,
        }
    }

    /// x86-64 Linux ELF.
    pub const X86_64_LINUX: Self = Self {
        format: BinaryFormat::Elf,
        arch: Architecture::X86_64,
        endian: Endianness::Little,
        pointer_width: PointerWidth::Bits64,
        os: OperatingSystem::Linux,
    };

    /// AArch64 Linux ELF.
    pub const AARCH64_LINUX: Self = Self {
        format: BinaryFormat::Elf,
        arch: Architecture::Aarch64,
        endian: Endianness::Little,
        pointer_width: PointerWidth::Bits64,
        os: OperatingSystem::Linux,
    };

    /// Whether addresses are 64 bits wide.
    #[must_use]
    pub const fn is_64bit(self) -> bool {
        matches!(self.pointer_width, PointerWidth::Bits64)
    }
}

/// `arch-os-format`, each as its variant is spelled: `X86_64-Linux-Elf`.
/// For messages; it is not a GNU triple or an emulation name.
impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}-{:?}-{:?}", self.arch, self.os, self.format)
    }
}
