//! PE-specific link options.
//!
//! [`PeOptions`] is what the PE backend reads. The command line fills it in
//! through [`PeOptions::from_link_options`], which maps
//! [`LinkOptions::pe`](crate::args::LinkOptions::pe) — the MinGW options
//! `--subsystem`, `--out-implib`, `--dynamicbase`, … — together with the
//! shared options that also matter to PE (`-shared`, `--image-base`,
//! `-nostdlib`). Library callers can build a [`PeOptions`] directly instead;
//! every field has a GNU ld `i386pep` default.

use std::path::PathBuf;

use crate::args::{AutoImageBase, FunctionPad, LinkOptions, OutputKind, PeHybrid, StripMode};
use crate::error::{Error, Result};

use super::machine::{Machine, Names};
use super::read::consts::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_ARM64EC,
    IMAGE_FILE_MACHINE_ARM64X, IMAGE_SUBSYSTEM_NATIVE, IMAGE_SUBSYSTEM_WINDOWS_CUI,
    IMAGE_SUBSYSTEM_WINDOWS_GUI,
};

/// Default image base of a PE32+ executable.
pub const DEFAULT_IMAGE_BASE_EXE: u64 = 0x1_4000_0000;
/// Default image base of a PE32+ DLL.
pub const DEFAULT_IMAGE_BASE_DLL: u64 = 0x1_8000_0000;
/// Default section alignment (the page size).
pub const DEFAULT_SECTION_ALIGNMENT: u32 = 0x1000;
/// Default file alignment.
pub const DEFAULT_FILE_ALIGNMENT: u32 = 0x200;
/// Default stack reserve of a MinGW image.
pub const DEFAULT_STACK_RESERVE: u64 = 0x20_0000;
/// Default stack commit of a MinGW image.
pub const DEFAULT_STACK_COMMIT: u64 = 0x1000;
/// Default heap reserve of a MinGW image.
pub const DEFAULT_HEAP_RESERVE: u64 = 0x10_0000;
/// Default heap commit of a MinGW image.
pub const DEFAULT_HEAP_COMMIT: u64 = 0x1000;

/// A `MAJOR[.MINOR]` version pair in the optional header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Version {
    /// Major version.
    pub major: u16,
    /// Minor version.
    pub minor: u16,
}

impl Version {
    /// A version pair.
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }
}

/// How MinGW auto-import handles references to imported data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AutoImport {
    /// `--disable-auto-import`: a direct reference to imported data is an
    /// error.
    Disabled,
    /// `--enable-auto-import` (the MinGW default): the reference is fixed up
    /// at run time through `__RUNTIME_PSEUDO_RELOC_LIST__`.
    #[default]
    Enabled,
}

/// Everything the PE backend needs to describe an image.
///
/// Every field has a MinGW `ld` default, so
/// [`PeOptions::from_link_options`] on a command line that names no PE
/// option produces the binary `x86_64-w64-mingw32-gcc` expects.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeOptions {
    /// `Machine` (`IMAGE_FILE_MACHINE_*`) of the output.
    pub machine: u16,
    /// `--dll` / `-shared`: produce a DLL.
    pub dll: bool,
    /// `--image-base`. `None` uses the default for the output kind.
    pub image_base: Option<u64>,
    /// `--enable-auto-image-base[=ADDRESS]`: a DLL with no `--image-base`
    /// gets a base derived from a hash of its output name, starting at
    /// this address, so that DLLs built without thought for their bases
    /// rarely collide. `None` (`--disable-auto-image-base`, the default)
    /// uses the fixed default. See [`PeOptions::auto_dll_image_base`].
    pub auto_image_base: Option<u64>,
    /// `--section-alignment`.
    pub section_alignment: u32,
    /// `--file-alignment`.
    pub file_alignment: u32,
    /// `--subsystem`. `None` infers it from the entry point.
    pub subsystem: Option<u16>,
    /// `--major-subsystem-version` / `--minor-subsystem-version`.
    pub subsystem_version: Version,
    /// `--major-os-version` / `--minor-os-version`.
    pub os_version: Version,
    /// `--major-image-version` / `--minor-image-version`.
    pub image_version: Version,
    /// `--stack reserve[,commit]`.
    pub stack: (u64, u64),
    /// `--heap reserve[,commit]`.
    pub heap: (u64, u64),
    /// `--dynamicbase`: emit `.reloc` and set `DYNAMIC_BASE`.
    pub dynamicbase: bool,
    /// `--nxcompat`.
    pub nxcompat: bool,
    /// `--high-entropy-va`.
    pub high_entropy_va: bool,
    /// `--tsaware`.
    pub tsaware: bool,
    /// `--no-seh`.
    pub no_seh: bool,
    /// `--appcontainer`.
    pub appcontainer: bool,
    /// `--forceinteg`.
    pub forceinteg: bool,
    /// `--no-isolation`.
    pub no_isolation: bool,
    /// `--no-bind`.
    pub no_bind: bool,
    /// `--wdmdriver`.
    pub wdmdriver: bool,
    /// `--large-address-aware`.
    pub large_address_aware: bool,
    /// `--disable-reloc-section`: never emit `.reloc`.
    pub disable_reloc_section: bool,
    /// `--insert-timestamp`: use the current time instead of 0.
    pub insert_timestamp: bool,
    /// `--out-implib`: write an import library for the exports.
    pub out_implib: Option<PathBuf>,
    /// `--output-def`: write a `.def` file for the exports.
    pub output_def: Option<PathBuf>,
    /// Receives the import library instead of the file
    /// [`out_implib`](Self::out_implib) names, which is then only a name
    /// (the library's member and symbol names derive from it). `None`
    /// writes the file, also when the image itself goes to
    /// [`LinkOptions::output_buffer`].
    pub implib_buffer: Option<crate::args::OutputBuffer>,
    /// Receives the module-definition file instead of the file
    /// [`output_def`](Self::output_def) names.
    pub def_buffer: Option<crate::args::OutputBuffer>,
    /// A `.def` file naming exports and the output name.
    pub def_file: Option<PathBuf>,
    /// `--native-def`: a `.def` file naming the exports of an ARM64X
    /// image's native half. [`def_file`](Self::def_file) is for the
    /// ARM64EC half.
    pub native_def: Option<PathBuf>,
    /// `--export-all-symbols`.
    pub export_all_symbols: bool,
    /// `--exclude-all-symbols`.
    pub exclude_all_symbols: bool,
    /// `--exclude-symbols`: names `--export-all-symbols` skips.
    pub exclude_symbols: Vec<Vec<u8>>,
    /// `--kill-at`: drop the `@N` suffix of stdcall names in exports.
    pub kill_at: bool,
    /// `--add-stdcall-alias`: also export the undecorated name.
    pub add_stdcall_alias: bool,
    /// `--enable-stdcall-fixup`: resolve `_foo@8` against `_foo`, and back.
    pub enable_stdcall_fixup: Option<bool>,
    /// `--enable-long-section-names` / `--disable-long-section-names`: keep
    /// a section name longer than eight bytes in the image, through the
    /// string table the symbol table carries. `None` leaves the choice to
    /// [`crate::coff::symtab::long_section_names`].
    pub enable_long_section_names: Option<bool>,
    /// `--enable-auto-import` / `--disable-auto-import`.
    pub auto_import: AutoImport,
    /// `--enable-runtime-pseudo-reloc`: emit the version 2 pseudo-relocation
    /// list auto-import needs.
    pub runtime_pseudo_reloc: bool,
    /// `--no-default-lib` / `-nostdlib`: ignore `.drectve` `-defaultlib:`.
    pub no_default_lib: bool,
    /// `-nodefaultlib:name` from `.drectve` and the command line.
    pub no_default_libs: Vec<Vec<u8>>,
    /// `--exclude-modules-for-implib`: objects and archives whose symbols the
    /// import library omits.
    pub exclude_modules_for_implib: Vec<Vec<u8>>,
    /// The import library's `DT_SONAME` equivalent: the DLL name recorded in
    /// it. Defaults to the output file name.
    pub implib_dll_name: Option<Vec<u8>>,
    /// `-export:` specifications from the command line (`.drectve` adds more).
    pub exports: Vec<Vec<u8>>,
    /// `--warn-duplicate-exports`.
    pub warn_duplicate_exports: bool,
    /// `--delayload`: DLLs to load at the first call of one of their
    /// functions, by name without regard to case. See [`super::delay`].
    pub delay_load: Vec<Vec<u8>>,
    /// `--dll-search-prefix`.
    pub dll_search_prefix: Option<String>,
    /// `--compat-implib`: define `___imp_NAME` in the import library too.
    pub compat_implib: bool,
    /// `--[no-]leading-underscore`; `None` is the machine's convention.
    pub leading_underscore: Option<bool>,
    /// `--force-exe-suffix`.
    pub force_exe_suffix: bool,
    /// `--base-file`.
    pub base_file: Option<PathBuf>,
    /// `--dependent-load-flag`.
    pub dependent_load_flags: u16,
    /// `--functionpadmin`.
    pub function_pad: FunctionPad,
    /// `--guard-cf`.
    pub guard_cf: bool,
    /// Whether `--guard-cf` covers `longjmp`.
    pub guard_longjmp: bool,
    /// SafeSEH on i386: the table of registered exception handlers the
    /// load configuration points at.
    ///
    /// `None` (the default, and what the command line gives) builds the
    /// table when the image refers to `___safe_se_handler_table` and every
    /// object is SafeSEH-compatible, as `link.exe` does; otherwise the
    /// table symbols are 0. `Some(true)` is `link.exe`'s `/SAFESEH`: an
    /// incompatible object is an error. `Some(false)` is `/SAFESEH:NO`.
    pub safe_seh: Option<bool>,
}

impl Default for PeOptions {
    fn default() -> Self {
        Self::for_machine(IMAGE_FILE_MACHINE_AMD64)
    }
}

impl PeOptions {
    /// GNU `ld`'s defaults for an image of `machine`: `i386pep` for
    /// x86-64, `i386pe` for i386 and `arm64pe` for ARM64.
    ///
    /// They differ in the version fields and in `LARGE_ADDRESS_AWARE`:
    /// `i386pe` writes image version 1.0 and subsystem version 4.0 and
    /// leaves a 32-bit image limited to 2 GiB unless asked; `arm64pe`
    /// follows lld's MinGW driver (the one llvm-mingw uses) with operating
    /// system and subsystem versions 6.0, the oldest Windows on ARM64.
    #[must_use]
    pub fn for_machine(machine: u16) -> Self {
        let target = Machine::or_default(machine);
        let (os_version, image_version, subsystem_version) = match target {
            Machine::Amd64 => (Version::new(4, 0), Version::new(0, 0), Version::new(5, 2)),
            Machine::I386 => (Version::new(4, 0), Version::new(1, 0), Version::new(4, 0)),
            Machine::Arm64 | Machine::Arm64Ec | Machine::Arm64X => {
                (Version::new(6, 0), Version::new(0, 0), Version::new(6, 0))
            }
        };
        Self {
            machine,
            dll: false,
            image_base: None,
            auto_image_base: None,
            section_alignment: DEFAULT_SECTION_ALIGNMENT,
            file_alignment: DEFAULT_FILE_ALIGNMENT,
            subsystem: None,
            subsystem_version,
            os_version,
            image_version,
            stack: (DEFAULT_STACK_RESERVE, DEFAULT_STACK_COMMIT),
            heap: (DEFAULT_HEAP_RESERVE, DEFAULT_HEAP_COMMIT),
            dynamicbase: true,
            nxcompat: true,
            high_entropy_va: true,
            tsaware: false,
            no_seh: false,
            appcontainer: false,
            forceinteg: false,
            no_isolation: false,
            no_bind: false,
            wdmdriver: false,
            large_address_aware: !target.is_pe32(),
            disable_reloc_section: false,
            insert_timestamp: false,
            out_implib: None,
            output_def: None,
            implib_buffer: None,
            def_buffer: None,
            def_file: None,
            native_def: None,
            export_all_symbols: false,
            exclude_all_symbols: false,
            exclude_symbols: Vec::new(),
            kill_at: false,
            add_stdcall_alias: false,
            enable_stdcall_fixup: None,
            enable_long_section_names: None,
            auto_import: AutoImport::Enabled,
            runtime_pseudo_reloc: true,
            no_default_lib: false,
            no_default_libs: Vec::new(),
            exclude_modules_for_implib: Vec::new(),
            implib_dll_name: None,
            exports: Vec::new(),
            warn_duplicate_exports: false,
            delay_load: Vec::new(),
            dll_search_prefix: None,
            compat_implib: false,
            leading_underscore: None,
            force_exe_suffix: false,
            base_file: None,
            dependent_load_flags: 0,
            function_pad: FunctionPad::None,
            guard_cf: false,
            guard_longjmp: true,
            safe_seh: None,
        }
    }

    /// The machine, as the backend's [`Machine`].
    ///
    /// A value [`validate`](Self::validate) rejects reads as x86-64.
    #[must_use]
    pub fn target(&self) -> Machine {
        Machine::or_default(self.machine)
    }

    /// How C names are written as COFF symbols.
    #[must_use]
    pub fn names(&self) -> Names {
        Names {
            underscores: self
                .leading_underscore
                .unwrap_or_else(|| self.target().underscores()),
        }
    }

    /// The PE options a command line asks for.
    ///
    /// Everything comes from [`LinkOptions`]: the MinGW options from
    /// [`LinkOptions::pe`], `-shared` and `--dll` from
    /// [`kind`](LinkOptions::kind), and `--image-base`, `--export-dynamic`
    /// and `-nostdlib` from the shared options they already had. A field that
    /// no option sets (the import library's DLL name, `-nodefaultlib:` names
    /// and `.drectve` exports) keeps its default for library callers to set.
    #[must_use]
    pub fn from_link_options(options: &LinkOptions) -> Self {
        let pe = &options.pe;
        let dll = options.kind == OutputKind::Shared;
        let names = |list: &[String]| list.iter().map(|name| name.as_bytes().to_vec()).collect();
        let machine = options
            .target
            .and_then(|target| super::machine_for(target.arch))
            .unwrap_or(IMAGE_FILE_MACHINE_AMD64);
        let machine = match pe.hybrid {
            Some(PeHybrid::Arm64Ec) if machine == IMAGE_FILE_MACHINE_ARM64 => {
                IMAGE_FILE_MACHINE_ARM64EC
            }
            Some(PeHybrid::Arm64X) if machine == IMAGE_FILE_MACHINE_ARM64 => {
                IMAGE_FILE_MACHINE_ARM64X
            }
            _ => machine,
        };
        // The emulation's default where the command line said nothing.
        let base = Self::for_machine(machine);
        let explicit = pe.explicit;
        let pick = |given: bool, value: Version, default: Version| {
            if given { value } else { default }
        };
        Self {
            machine,
            dll,
            image_base: options.image_base,
            auto_image_base: match pe.auto_image_base {
                AutoImageBase::Enabled => {
                    Some(Machine::or_default(machine).auto_image_base_start())
                }
                AutoImageBase::From(start) => Some(start),
                _ => None,
            },
            section_alignment: pe.section_alignment,
            file_alignment: pe.file_alignment,
            subsystem: pe.subsystem,
            subsystem_version: pick(
                explicit.subsystem_version,
                Version::new(pe.major_subsystem_version, pe.minor_subsystem_version),
                base.subsystem_version,
            ),
            os_version: pick(
                explicit.os_version,
                Version::new(pe.major_os_version, pe.minor_os_version),
                base.os_version,
            ),
            image_version: pick(
                explicit.image_version,
                Version::new(pe.major_image_version, pe.minor_image_version),
                base.image_version,
            ),
            stack: pe.stack,
            heap: pe.heap,
            dynamicbase: pe.dynamicbase,
            nxcompat: pe.nxcompat,
            high_entropy_va: pe.high_entropy_va,
            tsaware: pe.tsaware,
            no_seh: pe.no_seh,
            appcontainer: pe.appcontainer,
            forceinteg: pe.forceinteg,
            no_isolation: pe.no_isolation,
            no_bind: pe.no_bind,
            wdmdriver: pe.wdmdriver,
            large_address_aware: if explicit.large_address_aware {
                pe.large_address_aware
            } else {
                base.large_address_aware
            },
            disable_reloc_section: !pe.reloc_section,
            insert_timestamp: pe.insert_timestamp,
            out_implib: pe.out_implib.clone(),
            output_def: pe.output_def.clone(),
            implib_buffer: pe.implib_buffer.clone(),
            def_buffer: pe.def_buffer.clone(),
            def_file: pe.def_file.clone(),
            native_def: pe.native_def.clone(),
            export_all_symbols: pe.export_all_symbols || (dll && options.export_dynamic),
            exclude_all_symbols: pe.exclude_all_symbols,
            exclude_symbols: names(&pe.exclude_symbols),
            kill_at: pe.kill_at,
            add_stdcall_alias: pe.add_stdcall_alias,
            enable_stdcall_fixup: pe.stdcall_fixup,
            enable_long_section_names: pe.long_section_names,
            auto_import: if pe.auto_import {
                AutoImport::Enabled
            } else {
                AutoImport::Disabled
            },
            runtime_pseudo_reloc: pe.runtime_pseudo_reloc,
            no_default_lib: options.nostdlib,
            no_default_libs: Vec::new(),
            exclude_modules_for_implib: names(&pe.exclude_modules_for_implib),
            implib_dll_name: None,
            exports: names(&pe.exports),
            warn_duplicate_exports: pe.warn_duplicate_exports,
            delay_load: names(&pe.delay_load),
            dll_search_prefix: pe.dll_search_prefix.clone(),
            compat_implib: pe.compat_implib,
            leading_underscore: pe.leading_underscore,
            force_exe_suffix: pe.force_exe_suffix,
            base_file: pe.base_file.clone(),
            dependent_load_flags: pe.dependent_load_flags,
            function_pad: pe.function_pad,
            guard_cf: pe.guard_cf,
            guard_longjmp: pe.guard_longjmp.unwrap_or(true),
            safe_seh: None,
        }
    }

    /// The image base: `--image-base`, or the default for the output kind.
    #[must_use]
    pub fn effective_image_base(&self) -> u64 {
        self.image_base
            .unwrap_or_else(|| self.target().default_image_base(self.dll))
    }

    /// The image base `--enable-auto-image-base` gives the DLL written to
    /// `output`, or `None` when the option is off, the output is not a DLL
    /// or `--image-base` chose one.
    ///
    /// This is GNU `ld`'s `compute_dll_image_base`: the start address plus
    /// some bits of a hash of the output file name, as it was written on
    /// the command line. `i386pe` spreads DLLs over 1024 slots of 256 KiB
    /// above `0x61500000`; `i386pep` over 131072 slots of 64 KiB above
    /// `0x1C0000000`. ARM64 uses the `i386pep` rule.
    #[must_use]
    pub fn auto_dll_image_base(&self, output: &std::path::Path) -> Option<u64> {
        let start = self.auto_image_base?;
        if !self.dll || self.image_base.is_some() {
            return None;
        }
        let hash = gnu_name_hash(output.as_os_str().as_encoded_bytes());
        let mask = if self.target().is_pe32() {
            0x0FFC_0000
        } else {
            0x1_FFFF_0000
        };
        Some(start.wrapping_add(hash.wrapping_shl(16) & mask))
    }

    /// Rejects alignments PE cannot express.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Option`] if either alignment is not a power of two, if
    /// the file alignment is outside 512–64 KiB, or if the section alignment
    /// is smaller than the file alignment.
    pub fn validate(&self) -> Result<()> {
        let bad = |what: &str, value: u64| Error::Option(format!("invalid {what}: {value:#x}"));
        if !self.file_alignment.is_power_of_two()
            || !(512..=0x1_0000).contains(&self.file_alignment)
        {
            return Err(bad("--file-alignment", u64::from(self.file_alignment)));
        }
        if !self.section_alignment.is_power_of_two() {
            return Err(bad(
                "--section-alignment",
                u64::from(self.section_alignment),
            ));
        }
        if self.section_alignment < self.file_alignment {
            return Err(Error::Option(
                "--section-alignment must be at least --file-alignment".into(),
            ));
        }
        if !self.effective_image_base().is_multiple_of(0x1_0000) {
            return Err(bad("--image-base", self.effective_image_base()));
        }
        let machine = Machine::from_coff(self.machine)?;
        if machine.is_pe32() && u32::try_from(self.effective_image_base()).is_err() {
            return Err(bad("--image-base", self.effective_image_base()));
        }
        // Windows refuses to load an ARM64 image that cannot be relocated,
        // and lld rejects the combination for the same reason.
        if (machine == Machine::Arm64 || machine.is_ec()) && !self.dynamicbase {
            return Err(Error::Option(
                "--disable-dynamicbase is not compatible with ARM64".into(),
            ));
        }
        if machine.is_hybrid() && self.disable_reloc_section {
            return Err(Error::Option(
                "--disable-reloc-section is not compatible with ARM64X: the dynamic relocations \
                 are in .reloc"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Whether the output keeps a COFF symbol table (`-s` / `--strip-all`
    /// drops it).
    #[must_use]
    pub fn keep_symbols(options: &LinkOptions) -> bool {
        options.strip < StripMode::All
    }
}

/// GNU `ld`'s `strhash` (`pe.em`), which `--enable-auto-image-base` applies
/// to the output file name. The arithmetic is that of a 64-bit
/// `unsigned long`, as on the hosts MinGW cross linkers run on.
fn gnu_name_hash(name: &[u8]) -> u64 {
    let mix = |hash: u64, value: u64| {
        let hash = hash
            .wrapping_add(value)
            .wrapping_add(value.wrapping_shl(17));
        hash ^ (hash >> 2)
    };
    let hash = name
        .iter()
        .fold(0u64, |hash, &byte| mix(hash, u64::from(byte)));
    mix(hash, u64::try_from(name.len()).unwrap_or(u64::MAX))
}

/// The leading number of `text` as `strtoul(text, NULL, 0)` reads it: `0x`
/// hexadecimal, a leading `0` octal, decimal otherwise, stopping at the
/// first character that is not a digit, and 0 when there is none.
pub(crate) fn parse_c_unsigned(text: &str) -> u64 {
    let (digits, radix) =
        if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (hex, 16)
        } else if text.starts_with('0') {
            (text, 8)
        } else {
            (text, 10)
        };
    let mut value = 0u64;
    for digit in digits.chars().map_while(|c| c.to_digit(radix)) {
        value = value
            .saturating_mul(u64::from(radix))
            .saturating_add(u64::from(digit));
    }
    value
}

/// The subsystem a `--subsystem` value names, with its optional
/// `,major[.minor]` version.
///
/// # Errors
///
/// Returns [`Error::Option`] for an unknown subsystem name.
pub fn parse_subsystem(value: &str) -> Result<(u16, Option<Version>)> {
    let (name, version) = match value.split_once([',', ':']) {
        Some((name, version)) => (name, Some(version)),
        None => (value, None),
    };
    let subsystem = match name.to_ascii_lowercase().as_str() {
        "console" => IMAGE_SUBSYSTEM_WINDOWS_CUI,
        "windows" => IMAGE_SUBSYSTEM_WINDOWS_GUI,
        "native" => IMAGE_SUBSYSTEM_NATIVE,
        "posix" => 7,
        "wince" => 9,
        "efi-app" | "efi_application" => 10,
        "efi-bsd" | "efi_boot_service_driver" => 11,
        "efi-rtd" | "efi_runtime_driver" => 12,
        "efi-rom" | "efi_rom" => 13,
        "xbox" => 14,
        digits => {
            return digits
                .parse::<u16>()
                .map(|n| (n, None))
                .map_err(|_| Error::Option(format!("unknown subsystem `{name}`")));
        }
    };
    let version = match version {
        None => None,
        Some(text) => {
            let (major, minor) = match text.split_once('.') {
                Some((major, minor)) => (major, Some(minor)),
                None => (text, None),
            };
            let parse = |field: &str| {
                field
                    .parse::<u16>()
                    .map_err(|_| Error::Option(format!("invalid subsystem version `{text}`")))
            };
            Some(Version::new(
                parse(major)?,
                match minor {
                    Some(minor) => parse(minor)?,
                    None => 0,
                },
            ))
        }
    };
    Ok((subsystem, version))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bases GNU ld 2.44 gives these DLL names (`i386pep` and
    /// `i386pe`, `-shared --enable-auto-image-base`).
    #[test]
    fn auto_image_base_matches_gnu_ld() {
        use super::super::read::consts::IMAGE_FILE_MACHINE_I386;
        use std::path::Path;
        let dll = |machine: u16, start: Option<u64>| PeOptions {
            dll: true,
            auto_image_base: Some(
                start.unwrap_or_else(|| Machine::or_default(machine).auto_image_base_start()),
            ),
            ..PeOptions::for_machine(machine)
        };
        let amd64 = dll(IMAGE_FILE_MACHINE_AMD64, None);
        for (name, base) in [
            ("a.dll", 0x3_A4DA_0000u64),
            ("libfoo.dll", 0x2_E3E1_0000),
            ("sub/x.dll", 0x3_9F64_0000),
        ] {
            assert_eq!(amd64.auto_dll_image_base(Path::new(name)), Some(base));
        }
        let i386 = dll(IMAGE_FILE_MACHINE_I386, None);
        assert_eq!(
            i386.auto_dll_image_base(Path::new("b32.dll")),
            Some(0x709C_0000)
        );
        // `--enable-auto-image-base=0x20000000`.
        let moved = dll(IMAGE_FILE_MACHINE_I386, Some(0x2000_0000));
        assert_eq!(
            moved.auto_dll_image_base(Path::new("b32.dll")),
            Some(0x2F4C_0000)
        );
        // Only a DLL without `--image-base` gets one.
        let exe = PeOptions {
            dll: false,
            ..amd64.clone()
        };
        assert_eq!(exe.auto_dll_image_base(Path::new("a.exe")), None);
        let fixed = PeOptions {
            image_base: Some(0x1000_0000),
            ..amd64.clone()
        };
        assert_eq!(fixed.auto_dll_image_base(Path::new("a.dll")), None);
        assert_eq!(
            PeOptions::default().auto_dll_image_base(Path::new("a.dll")),
            None
        );
    }

    #[test]
    fn auto_image_base_options_are_read_in_order() {
        let parse = |words: &[&str]| {
            let mut argv = vec!["qld", "-m", "i386pe", "-shared", "a.o"];
            argv.extend_from_slice(words);
            match crate::parse_gnu(&argv) {
                Ok(crate::ParseOutcome::Link(parsed)) => {
                    PeOptions::from_link_options(parsed.options()).auto_image_base
                }
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&["--enable-auto-image-base"]), Some(0x6150_0000));
        assert_eq!(
            parse(&["--enable-auto-image-base=0x20000000"]),
            Some(0x2000_0000)
        );
        assert_eq!(
            parse(&["--enable-auto-image-base", "--disable-auto-image-base"]),
            None
        );
        assert_eq!(
            parse(&["--disable-auto-image-base", "-enable-auto-image-base"]),
            Some(0x6150_0000)
        );
        assert_eq!(parse_c_unsigned("010"), 8);
        assert_eq!(parse_c_unsigned("12k"), 12);
        assert_eq!(parse_c_unsigned("zz"), 0);
    }

    #[test]
    fn defaults_follow_mingw() {
        let options = PeOptions::default();
        assert_eq!(options.effective_image_base(), DEFAULT_IMAGE_BASE_EXE);
        let dll = PeOptions {
            dll: true,
            ..PeOptions::default()
        };
        assert_eq!(dll.effective_image_base(), DEFAULT_IMAGE_BASE_DLL);
        options.validate().unwrap();
    }

    #[test]
    fn rejects_bad_alignments() {
        let bad = PeOptions {
            file_alignment: 300,
            ..PeOptions::default()
        };
        assert!(bad.validate().is_err());
        let bad = PeOptions {
            section_alignment: 256,
            file_alignment: 512,
            ..PeOptions::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn command_line_defaults_match_the_mingw_defaults() {
        // A command line that names no PE option must describe exactly the
        // image `PeOptions::default()` does, so that the option table and
        // this module cannot drift apart.
        let options = LinkOptions::new();
        assert_eq!(PeOptions::from_link_options(&options), PeOptions::default());
    }

    #[test]
    fn shared_output_becomes_a_dll() {
        let options = LinkOptions {
            kind: OutputKind::Shared,
            export_dynamic: true,
            nostdlib: true,
            ..LinkOptions::new()
        };
        let pe = PeOptions::from_link_options(&options);
        assert!(pe.dll && pe.export_all_symbols && pe.no_default_lib);
        assert_eq!(pe.effective_image_base(), DEFAULT_IMAGE_BASE_DLL);
    }

    #[test]
    fn subsystems() {
        assert_eq!(
            parse_subsystem("console").unwrap(),
            (IMAGE_SUBSYSTEM_WINDOWS_CUI, None)
        );
        assert_eq!(
            parse_subsystem("windows,6.1").unwrap(),
            (IMAGE_SUBSYSTEM_WINDOWS_GUI, Some(Version::new(6, 1)))
        );
        assert_eq!(parse_subsystem("10").unwrap(), (10, None));
        assert!(parse_subsystem("bogus").is_err());
    }
}
