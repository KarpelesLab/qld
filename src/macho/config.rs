//! The settings of one architecture's link, derived from [`LinkOptions`].

#![deny(clippy::arithmetic_side_effects)]

use std::path::PathBuf;

use crate::args::LinkOptions;
use crate::args::darwin::{MachOutputType, PlatformVersion, UndefinedTreatment, UuidMode};
use crate::error::{Error, Result};
use crate::macho::read::Arch;
use crate::macho::read::commands::PackedVersion;
use crate::macho::read::consts::{
    CPU_TYPE_ARM64, CPU_TYPE_ARM64_32, CPU_TYPE_X86_64, DYLD_CHAINED_PTR_32, DYLD_CHAINED_PTR_64,
    DYLD_CHAINED_PTR_ARM64E, DYLD_CHAINED_PTR_ARM64E_USERLAND24, PLATFORM_BRIDGEOS,
    PLATFORM_DRIVERKIT, PLATFORM_IOS, PLATFORM_IOSSIMULATOR, PLATFORM_MACCATALYST, PLATFORM_MACOS,
    PLATFORM_TVOS, PLATFORM_TVOSSIMULATOR, PLATFORM_WATCHOS, PLATFORM_WATCHOSSIMULATOR,
    PLATFORM_XROS, PLATFORM_XROS_SIMULATOR,
};

/// Everything one slice's link needs to know.
#[derive(Clone, Debug)]
pub struct Config {
    /// The architecture being linked.
    pub arch: Arch,
    /// What kind of file is produced.
    pub output_type: MachOutputType,
    /// Platform and versions for `LC_BUILD_VERSION`.
    pub platform: PlatformVersion,
    /// Segment alignment: 16 KiB on arm64 and arm64_32, 4 KiB on x86_64.
    pub page_size: u64,
    /// `LC_DYLD_CHAINED_FIXUPS` rather than `LC_DYLD_INFO_ONLY`.
    pub chained_fixups: bool,
    /// Stubs bind lazily (`__la_symbol_ptr`, `__stub_helper` and
    /// `dyld_stub_binder`): `LC_DYLD_INFO_ONLY` images, unless
    /// `-bind_at_load`.
    pub lazy_binding: bool,
    /// The chained pointer format (`DYLD_CHAINED_PTR_*`): `_64`, `_32` on
    /// arm64_32, or on
    /// arm64e `_ARM64E` or `_ARM64E_USERLAND24` (from macOS 12, iOS 15,
    /// as ld64 chooses).
    pub pointer_format: u16,
    /// `__DATA_CONST` is used for pointers made read-only after fixups.
    pub data_const: bool,
    /// Size of `__PAGEZERO` (executables only; 0 means none).
    pub pagezero: u64,
    /// Address of the Mach-O header.
    pub image_base: u64,
    /// Bytes reserved after the load commands.
    pub headerpad: u64,
    /// Leave room to rewrite every dylib path to `MAXPATHLEN`.
    pub headerpad_max_install_names: bool,
    /// Write an ad-hoc code signature.
    pub sign: bool,
    /// The entry symbol (executables).
    pub entry: Option<Vec<u8>>,
    /// Install name (dylibs).
    pub install_name: Vec<u8>,
    /// Current version (dylibs).
    pub current_version: PackedVersion,
    /// Compatibility version (dylibs).
    pub compatibility_version: PackedVersion,
    /// `-dead_strip`.
    pub dead_strip: bool,
    /// `-undefined`.
    pub undefined: UndefinedTreatment,
    /// Write `LC_UUID`.
    pub uuid: bool,
    /// The output file name, used as the code signature identifier.
    pub identifier: Vec<u8>,
    /// Write the STABS debug map.
    pub debug_map: bool,
    /// `-oso_prefix`.
    pub oso_prefix: Option<PathBuf>,
    /// `-flat_namespace`: imports are bound by name in any image.
    pub flat_namespace: bool,
    /// `-force_flat_namespace`: `MH_FORCE_FLAT`.
    pub force_flat_namespace: bool,
    /// Objective-C method lists in the relative form
    /// (`-objc_relative_method_lists`).
    pub relative_method_lists: bool,
    /// `-objc_category_merging`.
    pub objc_category_merging: bool,
}

/// The first deployment target of each platform where ld64 defaults to
/// chained fixups.
fn chained_fixups_by_default(platform: &PlatformVersion) -> bool {
    let min = match platform.platform {
        PLATFORM_MACOS => PackedVersion::new(12, 0, 0),
        PLATFORM_IOS | PLATFORM_TVOS | PLATFORM_MACCATALYST => PackedVersion::new(15, 0, 0),
        PLATFORM_IOSSIMULATOR | PLATFORM_TVOSSIMULATOR => PackedVersion::new(15, 0, 0),
        PLATFORM_WATCHOS | PLATFORM_WATCHOSSIMULATOR => PackedVersion::new(8, 0, 0),
        PLATFORM_XROS | PLATFORM_XROS_SIMULATOR | PLATFORM_DRIVERKIT => PackedVersion::new(1, 0, 0),
        _ => return false,
    };
    platform.min.0 >= min.0
}

/// Whether Objective-C method lists are relative by default: from macOS 11,
/// iOS and tvOS 14, watchOS 7, bridgeOS 5 and visionOS 1, as in ld64 and
/// lld (not in the simulators).
fn relative_method_lists_by_default(platform: &PlatformVersion) -> bool {
    let min = match platform.platform {
        PLATFORM_MACOS => PackedVersion::new(10, 16, 0),
        PLATFORM_IOS | PLATFORM_TVOS => PackedVersion::new(14, 0, 0),
        PLATFORM_WATCHOS => PackedVersion::new(7, 0, 0),
        PLATFORM_BRIDGEOS => PackedVersion::new(5, 0, 0),
        PLATFORM_XROS => PackedVersion::new(1, 0, 0),
        _ => return false,
    };
    platform.min.0 >= min.0
}

/// Whether `__DATA_CONST` is used, as in lld: macOS 10.15, iOS 13 and later.
fn data_const_by_default(platform: &PlatformVersion) -> bool {
    let min = match platform.platform {
        PLATFORM_MACOS => PackedVersion::new(10, 15, 0),
        PLATFORM_IOS | PLATFORM_IOSSIMULATOR | PLATFORM_TVOS | PLATFORM_TVOSSIMULATOR => {
            PackedVersion::new(13, 0, 0)
        }
        PLATFORM_WATCHOS | PLATFORM_WATCHOSSIMULATOR => PackedVersion::new(6, 0, 0),
        _ => PackedVersion::new(0, 0, 0),
    };
    platform.min.0 >= min.0
}

impl Config {
    /// Derives the configuration for `arch`.
    ///
    /// `inferred_platform` is the build version of the first object, used
    /// when the command line has no `-platform_version`.
    ///
    /// # Errors
    ///
    /// [`Error::Unimplemented`] for architectures other than arm64,
    /// arm64_32 and x86_64, and [`Error::Option`] for inconsistent options.
    pub fn new(
        options: &LinkOptions,
        arch: Arch,
        inferred_platform: Option<PlatformVersion>,
    ) -> Result<Self> {
        let darwin = &options.darwin;
        let is_arm64 = match arch.cpu_type {
            CPU_TYPE_ARM64 | CPU_TYPE_ARM64_32 => true,
            CPU_TYPE_X86_64 => false,
            _ => {
                return Err(Error::Unimplemented(format!(
                    "Mach-O output for architecture {arch} (supported: arm64, arm64e, arm64_32 and x86_64)"
                )));
            }
        };
        let is64 = arch.is_64bit();
        let platform = darwin.platform.or(inferred_platform).unwrap_or(if !is64 {
            // The first watchOS with arm64_32.
            PlatformVersion {
                platform: PLATFORM_WATCHOS,
                min: PackedVersion::new(5, 0, 0),
                sdk: PackedVersion::new(5, 0, 0),
            }
        } else {
            PlatformVersion {
                platform: PLATFORM_MACOS,
                min: if is_arm64 {
                    PackedVersion::new(11, 0, 0)
                } else {
                    PackedVersion::new(10, 15, 0)
                },
                sdk: PackedVersion::new(11, 0, 0),
            }
        });
        let output_type = darwin.output_type;
        let is_exec = output_type == MachOutputType::Execute;
        if darwin.pie == Some(false) && is_arm64 && is_exec {
            return Err(Error::Option(
                "-no_pie is not supported for arm64 executables".into(),
            ));
        }
        if darwin.pie == Some(false) && is_exec {
            return Err(Error::Unimplemented(
                "non-PIE Mach-O executables (-no_pie)".into(),
            ));
        }
        let page_size = if is_arm64 { 0x4000 } else { 0x1000 };
        let pagezero = if is_exec {
            // 32-bit images reserve one page, not the low 4 GiB.
            darwin
                .pagezero_size
                .unwrap_or(if is64 { 0x1_0000_0000 } else { page_size })
        } else {
            0
        };
        if pagezero.checked_rem(page_size) != Some(0) {
            return Err(Error::Option(format!(
                "-pagezero_size {pagezero:#x} is not a multiple of the page size {page_size:#x}"
            )));
        }
        let image_base = darwin.image_base.unwrap_or(pagezero);
        if is_exec && image_base < pagezero {
            return Err(Error::Option(format!(
                "-image_base {image_base:#x} is inside __PAGEZERO"
            )));
        }
        let entry = is_exec.then(|| {
            options
                .entry
                .as_deref()
                .unwrap_or("_main")
                .as_bytes()
                .to_vec()
        });
        let output = options.output_path();
        let identifier = output
            .file_name()
            .map_or_else(|| b"a.out".to_vec(), |n| n.as_encoded_bytes().to_vec());
        let install_name = match (&options.soname, output_type) {
            (Some(name), _) => name.as_bytes().to_vec(),
            (None, MachOutputType::Dylib) => output.as_os_str().as_encoded_bytes().to_vec(),
            (None, _) => Vec::new(),
        };
        let relocatable = output_type == MachOutputType::Object;
        let arm64e = arch == Arch::ARM64E;
        // arm64e images always use chained fixups: authenticated pointers
        // have no other encoding.
        if arm64e && darwin.fixup_chains == Some(false) && !relocatable {
            return Err(Error::Option(
                "-no_fixup_chains: arm64e images need chained fixups".into(),
            ));
        }
        let chained_fixups = arm64e
            || darwin
                .fixup_chains
                .unwrap_or_else(|| chained_fixups_by_default(&platform));
        let pointer_format = match (arm64e, chained_fixups_by_default(&platform)) {
            (false, _) if !is64 => DYLD_CHAINED_PTR_32,
            (false, _) => DYLD_CHAINED_PTR_64,
            (true, true) => DYLD_CHAINED_PTR_ARM64E_USERLAND24,
            (true, false) => DYLD_CHAINED_PTR_ARM64E,
        };
        Ok(Self {
            arch,
            output_type,
            platform,
            page_size,
            chained_fixups,
            lazy_binding: !chained_fixups && !relocatable && !darwin.bind_at_load,
            pointer_format,
            data_const: data_const_by_default(&platform),
            pagezero,
            image_base,
            headerpad: darwin.headerpad.unwrap_or(32),
            headerpad_max_install_names: darwin.headerpad_max_install_names,
            // Objects are signed by the final link, not by `-r`.
            // Nothing runs an ad-hoc signed watchOS image, so ld64 and lld
            // sign arm64_32 only on request.
            sign: !relocatable && darwin.adhoc_codesign.unwrap_or(is_arm64 && is64),
            entry,
            install_name,
            current_version: darwin
                .current_version
                .unwrap_or(PackedVersion::new(1, 0, 0)),
            compatibility_version: darwin
                .compatibility_version
                .unwrap_or(PackedVersion::new(1, 0, 0)),
            // ld64 ignores `-dead_strip` with `-r`: the final link strips.
            dead_strip: options.gc_sections && !relocatable,
            undefined: darwin.undefined,
            uuid: darwin.uuid == UuidMode::Content && !relocatable,
            identifier,
            debug_map: options.strip == crate::args::StripMode::None,
            oso_prefix: darwin.oso_prefix.clone(),
            flat_namespace: darwin.flat_namespace,
            force_flat_namespace: darwin.force_flat_namespace,
            relative_method_lists: darwin
                .objc_relative_method_lists
                .unwrap_or_else(|| relative_method_lists_by_default(&platform)),
            objc_category_merging: darwin.objc_category_merging && !relocatable,
        })
    }

    /// Whether the output has arm64 instructions: arm64, arm64e or arm64_32.
    #[must_use]
    pub fn is_arm64(&self) -> bool {
        matches!(self.arch.cpu_type, CPU_TYPE_ARM64 | CPU_TYPE_ARM64_32)
    }

    /// Whether pointers and Mach-O structures are 64-bit: everything but
    /// arm64_32.
    #[must_use]
    pub fn is64(&self) -> bool {
        self.arch.is_64bit()
    }

    /// Size of a pointer, and the padding unit of load commands.
    #[must_use]
    pub fn word_size(&self) -> u64 {
        if self.is64() { 8 } else { 4 }
    }

    /// Alignment of a pointer, as a power of two.
    #[must_use]
    pub fn word_align(&self) -> u32 {
        if self.is64() { 3 } else { 2 }
    }

    /// Size of the Mach-O header.
    #[must_use]
    pub fn mach_header_size(&self) -> u64 {
        if self.is64() { 32 } else { 28 }
    }

    /// Size of a segment load command with `sections` sections.
    #[must_use]
    pub fn segment_command_size(&self, sections: usize) -> u64 {
        let (segment, section) = if self.is64() {
            (72u64, 80u64)
        } else {
            (56, 68)
        };
        segment.saturating_add(section.saturating_mul(super::buf::to_u64(sections)))
    }

    /// Whether the output is an executable.
    #[must_use]
    pub fn is_exec(&self) -> bool {
        self.output_type == MachOutputType::Execute
    }

    /// Whether the output is a relocatable object (`-r`).
    #[must_use]
    pub fn is_relocatable(&self) -> bool {
        self.output_type == MachOutputType::Object
    }

    /// Whether the output is arm64e (pointer authentication).
    #[must_use]
    pub fn is_arm64e(&self) -> bool {
        self.arch == Arch::ARM64E
    }

    /// Size of the code that starts `__stub_helper`, which calls
    /// `dyld_stub_binder`.
    #[must_use]
    pub fn stub_helper_header_size(&self) -> u64 {
        if self.is_arm64() { 24 } else { 16 }
    }

    /// Size of the `__stub_helper` entry of one lazily bound symbol.
    #[must_use]
    pub fn stub_helper_entry_size(&self) -> u64 {
        if self.is_arm64() { 12 } else { 10 }
    }

    /// Size of `__stubs` (arm64e: `__auth_stubs`) entries.
    #[must_use]
    pub fn stub_size(&self) -> u64 {
        if self.is_arm64e() {
            16
        } else if self.is_arm64() {
            12
        } else {
            6
        }
    }
}
