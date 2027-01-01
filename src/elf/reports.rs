//! Reports about the inputs and the output that an option asks for: the
//! `-z *-report=` keywords, `--warn-execstack` and `--warn-rwx-segments`.
//!
//! GNU `ld` on Linux gives the last two by default, depending on how it was
//! configured; qld, as lld and mold, only when asked.

#![deny(clippy::arithmetic_side_effects)]

use crate::args::{ExecStack, LinkOptions, PropertyReport, ReportLevel, WarnExecStack};
use crate::diag::{Diagnostic, DiagnosticSink, Severity};
use crate::ids::{FileId, SectionId};
use crate::symbols::Resolution;

use super::arch::Arch;
use super::inputs::ElfInput;
use super::layout::Layout;
use super::object::ObjectInput;
use super::read::ElfFormat;
use super::read::consts::{
    GNU_PROPERTY_AARCH64_FEATURE_1_BTI, GNU_PROPERTY_AARCH64_FEATURE_1_GCS,
    GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG, GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED,
    GNU_PROPERTY_RISCV_FEATURE_1_CFI_SS, GNU_PROPERTY_X86_FEATURE_1_LAM_U48,
    GNU_PROPERTY_X86_FEATURE_1_LAM_U57, PF_R, PF_W, PF_X, PT_LOAD, PT_TLS, SHF_EXECINSTR,
};
use super::refs::Refs;

/// `SHF_AARCH64_PURECODE`: the section holds no data that code reads.
const SHF_AARCH64_PURECODE: u64 = 0x2000_0000;

/// Emits `message` as an error or a warning, and returns the number of
/// errors.
fn emit(diagnostics: &dyn DiagnosticSink, error: bool, message: String) -> usize {
    diagnostics.emit(if error {
        Diagnostic::error(message)
    } else {
        Diagnostic::warning(message)
    });
    usize::from(error)
}

/// The reports about each live object. Returns the number of errors.
pub fn inputs<F: ElfFormat>(
    files: &[ElfInput<'_, F>],
    resolution: &Resolution<'_>,
    options: &LinkOptions,
    arch: Arch,
    diagnostics: &dyn DiagnosticSink,
) -> usize {
    let mut errors = super::synth::report_cet(files, resolution, options, arch, diagnostics)
        .saturating_add(exec_stack(files, resolution, options, diagnostics));
    if arch != Arch::X86_64 {
        for (given, name) in [
            (options.x86.lam_u48, "lam-u48"),
            (options.x86.lam_u57, "lam-u57"),
        ] {
            if given {
                diagnostics.emit(Diagnostic::warning(format!("-z {name} ignored")));
            }
        }
    }
    if arch == Arch::AArch64 {
        errors = errors.saturating_add(pauth(files, resolution, options, diagnostics));
    }
    if options.property_reports.is_empty() && options.isa_level_report == [false; 2] {
        return errors;
    }
    for (index, file) in files.iter().enumerate() {
        let Some(object) = &file.object else {
            continue;
        };
        if super::synth::is_package_note(file) || !resolution.is_live(FileId::new(index)) {
            continue;
        }
        for &(property, level) in &options.property_reports {
            if match property {
                PropertyReport::LamU48 => options.x86.lam_u48,
                PropertyReport::LamU57 => options.x86.lam_u48 || options.x86.lam_u57,
                _ => false,
            } {
                continue;
            }
            if let Some(missing) = missing(property, arch, object) {
                errors = errors.saturating_add(emit(
                    diagnostics,
                    level == ReportLevel::Error,
                    format!("{}: {missing}", file.display()),
                ));
            }
        }
        if matches!(arch, Arch::I386 | Arch::X32 | Arch::X86_64) {
            let properties = object.properties.unwrap_or_default();
            for (on, what, levels) in [
                (
                    options.isa_level_report[0],
                    "needed",
                    properties.x86_isa_1_needed,
                ),
                (
                    options.isa_level_report[1],
                    "used",
                    properties.x86_isa_1_used,
                ),
            ] {
                if let Some(levels) = levels.filter(|&levels| on && levels != 0) {
                    diagnostics.emit(Diagnostic::new(
                        Severity::Note,
                        format!("{}: x86 ISA {what}: {}", file.display(), isa_levels(levels)),
                    ));
                }
            }
        }
    }
    errors
}

/// A missing PAuth ABI declaration is meaningful only if another live
/// object declares one. A mismatch is always an error, including with
/// `-z pauth-report=none`. The PAC instruction feature bit is independent.
fn pauth<F: ElfFormat>(
    files: &[ElfInput<'_, F>],
    resolution: &Resolution<'_>,
    options: &LinkOptions,
    diagnostics: &dyn DiagnosticSink,
) -> usize {
    let objects = || {
        files.iter().enumerate().filter_map(|(i, file)| {
            let object = file.object.as_ref()?;
            if !resolution.is_live(FileId::new(i)) || super::synth::is_package_note(file) {
                return None;
            }
            Some((
                file,
                object.aarch64_attributes.as_ref().and_then(|a| a.pauth),
            ))
        })
    };
    let Some((reference, expected)) = objects().find_map(|(file, info)| Some((file, info?))) else {
        return 0;
    };
    let level = options
        .property_reports
        .iter()
        .find(|(property, _)| *property == PropertyReport::PAuth)
        .map_or(ReportLevel::None, |(_, level)| *level);
    let mut errors = 0usize;
    for (file, info) in objects() {
        let (error, message) = match info {
            None if level != ReportLevel::None => (
                level == ReportLevel::Error,
                format!(
                    "{}: -z pauth-report: file does not have AArch64 PAuth core info while '{}' has one",
                    file.display(),
                    reference.display()
                ),
            ),
            Some(got) if got != expected => (
                true,
                format!(
                    "incompatible values of AArch64 PAuth core info found: {} (platform {:#x}, version {:#x}) and {} (platform {:#x}, version {:#x})",
                    reference.display(),
                    expected.platform,
                    expected.version,
                    file.display(),
                    got.platform,
                    got.version
                ),
            ),
            _ => continue,
        };
        errors = errors.saturating_add(emit(diagnostics, error, message));
    }
    errors
}

/// The names of `GNU_PROPERTY_X86_ISA_1` bits, as GNU `ld` writes them.
fn isa_levels(levels: u32) -> String {
    let mut names: Vec<String> = ["x86-64-baseline", "x86-64-v2", "x86-64-v3", "x86-64-v4"]
        .iter()
        .zip(0u32..)
        .filter(|&(_, bit)| levels.checked_shr(bit).unwrap_or(0) & 1 != 0)
        .map(|(name, _)| (*name).to_owned())
        .collect();
    let unknown = levels & !0xf;
    if unknown != 0 {
        names.push(format!("<unknown: {unknown:x}>"));
    }
    names.join(", ")
}

/// What `object` lacks of `property`, in the words of the linker that has
/// the keyword; `None` if nothing, or if the target has no such property.
fn missing<F: ElfFormat>(
    property: PropertyReport,
    arch: Arch,
    object: &ObjectInput<'_, F>,
) -> Option<String> {
    use PropertyReport as P;
    let properties = object.properties.unwrap_or_default();
    let x86 = properties.x86_feature_1_and;
    let aarch64 = properties.aarch64_feature_1_and;
    let riscv = properties.riscv_feature_1_and;
    let riscv_target = matches!(arch, Arch::RiscV64 | Arch::RiscV32);
    let (applies, features, bit, name) = match property {
        P::LamU48 => (
            arch == Arch::X86_64,
            x86,
            GNU_PROPERTY_X86_FEATURE_1_LAM_U48,
            "LAM_U48",
        ),
        P::LamU57 => (
            arch == Arch::X86_64,
            x86,
            GNU_PROPERTY_X86_FEATURE_1_LAM_U57,
            "LAM_U57",
        ),
        P::Bti => (
            arch == Arch::AArch64,
            aarch64,
            GNU_PROPERTY_AARCH64_FEATURE_1_BTI,
            "bti-report: file does not have GNU_PROPERTY_AARCH64_FEATURE_1_BTI",
        ),
        P::Gcs => (
            arch == Arch::AArch64,
            aarch64,
            GNU_PROPERTY_AARCH64_FEATURE_1_GCS,
            "gcs-report: file does not have GNU_PROPERTY_AARCH64_FEATURE_1_GCS",
        ),
        P::ZicfilpUnlabeled => (
            riscv_target,
            riscv,
            GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED,
            "zicfilp-unlabeled-report: file does not have \
             GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED",
        ),
        P::ZicfilpFuncSig => (
            riscv_target,
            riscv,
            GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG,
            "zicfilp-func-sig-report: file does not have \
             GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG",
        ),
        P::Zicfiss => (
            riscv_target,
            riscv,
            GNU_PROPERTY_RISCV_FEATURE_1_CFI_SS,
            "zicfiss-report: file does not have GNU_PROPERTY_RISCV_FEATURE_1_CFI_SS",
        ),
        // Handled by `execute_only` and `pauth`.
        P::ExecuteOnly | P::PAuth => return None,
    };
    if !applies || features.unwrap_or(0) & bit != 0 {
        return None;
    }
    Some(match property {
        P::LamU48 | P::LamU57 => format!("missing {name} property"),
        _ => format!("-z {name} property"),
    })
}

/// `--warn-execstack`, `--warn-execstack-objects` and `--error-execstack`:
/// reports why the stack is executable, once.
fn exec_stack<F: ElfFormat>(
    files: &[ElfInput<'_, F>],
    resolution: &Resolution<'_>,
    options: &LinkOptions,
    diagnostics: &dyn DiagnosticSink,
) -> usize {
    let error = options.error_execstack;
    match options.warn_execstack {
        WarnExecStack::None => return 0,
        WarnExecStack::Default if !error => return 0,
        _ => {}
    }
    match options.exec_stack {
        ExecStack::NonExecutable => 0,
        ExecStack::Executable if options.warn_execstack == WarnExecStack::Objects => 0,
        ExecStack::Executable => emit(
            diagnostics,
            error,
            "enabling an executable stack because of -z execstack command line option".to_owned(),
        ),
        ExecStack::FromInputs => {
            let first = files.iter().enumerate().find(|(index, file)| {
                resolution.is_live(FileId::new(*index))
                    && file.object.as_ref().is_some_and(|object| object.exec_stack)
            });
            first.map_or(0, |(_, file)| {
                emit(
                    diagnostics,
                    error,
                    format!(
                        "{}: requires executable stack (because the .note.GNU-stack section is \
                         executable)",
                        file.display()
                    ),
                )
            })
        }
    }
}

/// `-z execute-only-report=`: the AArch64 code sections in the output that
/// may hold data. Returns the number of errors.
pub fn execute_only<F: ElfFormat>(
    refs: &Refs<'_, '_, F>,
    options: &LinkOptions,
    arch: Arch,
    diagnostics: &dyn DiagnosticSink,
) -> usize {
    let Some(&(_, level)) = options
        .property_reports
        .iter()
        .find(|(property, _)| *property == PropertyReport::ExecuteOnly)
    else {
        return 0;
    };
    if arch != Arch::AArch64 {
        return 0;
    }
    let mut errors = 0usize;
    for id in (0..refs.sections.len()).map(SectionId::new) {
        if !refs.sections.is_live(id) {
            continue;
        }
        let Some((file, section)) = refs.sections.locate(id).and_then(|(file, index)| {
            let file = refs.files.get(file)?;
            Some((file, file.object.as_ref()?.section(index)?))
        }) else {
            continue;
        };
        let flags = section.header.sh_flags;
        if flags & SHF_EXECINSTR == 0
            || flags & SHF_AARCH64_PURECODE != 0
            || section.header.sh_size == 0
        {
            continue;
        }
        errors = errors.saturating_add(emit(
            diagnostics,
            level == ReportLevel::Error,
            format!(
                "-z execute-only-report: {}:({}) does not have SHF_AARCH64_PURECODE flag set",
                file.display(),
                String::from_utf8_lossy(section.name)
            ),
        ));
    }
    errors
}

/// `--warn-rwx-segments` and `--error-rwx-segments`. Returns the number of
/// errors.
pub fn segments(
    layout: &Layout<'_>,
    options: &LinkOptions,
    diagnostics: &dyn DiagnosticSink,
) -> usize {
    let error = options.error_rwx_segments;
    if !options.warn_rwx_segments.unwrap_or(error) {
        return 0;
    }
    let output = options.output_path();
    let output = output.display();
    let any = |p_type: u32, flags: u32| {
        layout
            .segments
            .iter()
            .any(|s| s.p_type == p_type && s.flags & flags == flags)
    };
    let mut errors = 0usize;
    if any(PT_LOAD, PF_R | PF_W | PF_X) {
        errors = errors.saturating_add(emit(
            diagnostics,
            error,
            format!("{output} has a LOAD segment with RWX permissions"),
        ));
    }
    if any(PT_TLS, PF_X) {
        errors = errors.saturating_add(emit(
            diagnostics,
            error,
            format!("{output} has a TLS segment with execute permission"),
        ));
    }
    errors
}
