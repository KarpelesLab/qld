//! Per-relocation linking decisions, shared by the relocation scan and the
//! writer so the two always agree.
//!
//! [`decide`] combines the instruction-level classification
//! (`arch::x86_64::classify` and its AArch64 counterpart) with what the dynamic linker needs, following
//! lld's model:
//!
//! - **GOT, TLS and PLT accesses** set per-symbol needs ([`SymbolFlags`]),
//!   or per-file needs for local symbols. A call (`PLT32`) to a preemptible
//!   symbol goes through a PLT entry.
//! - **Absolute addresses** (`R_X86_64_64`) in position-independent output
//!   become `R_X86_64_RELATIVE`, or a symbolic `R_X86_64_64` when the
//!   symbol is preemptible.
//! - **Direct references from executables to shared library symbols**
//!   (`PC32`, `32S`, read-only `64`) get a copy relocation for data and a
//!   canonical PLT entry for functions, so the executable owns the address.
//! - **What cannot work** (a 32-bit absolute address in a PIE, a PC-relative
//!   reference to a preemptible symbol from a shared object, local-exec TLS
//!   in a shared object) is a [`Problem`], reported by the scan.
//!
//! A dynamic relocation in a read-only section is a text relocation
//! ([`Decision::text`]).

#![deny(clippy::arithmetic_side_effects)]

use crate::elf::read::Relocation;
use crate::elf::read::consts::{
    SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, STT_FUNC, STT_GNU_IFUNC, STT_TLS,
};
use crate::symbols::SymbolFlags;

use super::arch::{
    Arch, Class, ClassifyContext, ClassifyError, DynKind, GotKind, Kind, TlsMode, Width,
};
use super::export::{Mode, PREEMPTIBLE};
use super::refs::{Def, Target};
use super::scan::{NEEDS_GOTDTPOFF, NEEDS_IPLT};

/// Backend flag: a call to a symbol left undefined in a PIE of the x86
/// family, which GNU ld's backend gives a PLT entry before it knows the
/// symbol will not be dynamic. The entry, its `.got.plt` slot and its
/// `.rela.plt` relocation (`R_X86_64_NONE`) stay zero, as in GNU ld, and
/// calls go to the entry.
pub const UNBOUND_PLT: SymbolFlags = SymbolFlags::backend(11);

/// What the dynamic linker has to do for one relocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dynamic {
    /// Nothing: the value is final at link time.
    None,
    /// A relative relocation: the load base is added to `S + A`.
    Relative,
    /// A symbolic dynamic relocation against the symbol.
    Symbolic(DynKind),
}

/// Why a relocation cannot be linked in this output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    /// An absolute or PC-relative reference that position-independent
    /// output cannot express: recompile with `-fPIC`.
    NeedsPic,
    /// A local-exec TLS reference in a shared object, or to a shared
    /// library's variable.
    LocalExecTls,
    /// A direct data reference needs a copy relocation and copies are disabled.
    NoCopyReloc,
    /// The offset of a PLT entry (m68k `R_68K_PLT*O`) of a symbol that is
    /// defined in the output or has no dynamic linker to bind it, so that
    /// nothing gives it such an entry.
    NoPltEntry,
}

/// What a local symbol needs from the GOT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalNeed {
    /// Nothing.
    None,
    /// An address entry.
    Got,
    /// A module/offset pair.
    TlsGd,
    /// A thread pointer offset entry.
    GotTpOff,
    /// A TLS descriptor pair.
    TlsDesc,
    /// A module-relative TLS offset entry.
    GotDtpOff,
}

/// The decision for one relocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    /// The instruction-level classification.
    pub class: Class,
    /// The dynamic relocation it becomes, if any.
    pub dynamic: Dynamic,
    /// The dynamic relocation applies to a read-only section.
    pub text: bool,
    /// Needs of the relocation's global symbol.
    pub flags: SymbolFlags,
    /// Needs of the relocation's local symbol.
    pub local: LocalNeed,
    /// A module-local TLS pair is needed.
    pub tls_ld: bool,
    /// The relocation cannot be linked.
    pub problem: Option<Problem>,
}

/// What [`decide`] needs about the link.
#[derive(Clone, Copy, Debug)]
pub struct Context {
    /// The output mode.
    pub mode: Mode,
    /// `--relax` (the default).
    pub relax: bool,
    /// `-z copyreloc` (the default).
    pub copy_relocs: bool,
    /// `--ignore-function-address-equality` and
    /// `--ignore-data-address-equality`: an executable may use another
    /// address for a protected function, or data, than its library does.
    pub split_addresses: [bool; 2],
    /// `--no-tls-optimize`: thread-local variables are accessed as in a
    /// shared object. PowerPC64 only.
    pub keep_tls: bool,
    /// The architecture, chosen once per link.
    pub arch: Arch,
    /// Undefined weak symbols are 0 in an x86 executable, and in a
    /// position-dependent m68k one (GNU ld's backends): absolute references to them need no dynamic relocation,
    /// and in a static position-dependent executable GOT loads of them
    /// relax to the constant.
    pub weak_zero: bool,
    /// The symbol whose GOT relocations name the GOT itself
    /// ([`Arch::got_pointer_symbol`]): `None` except on m68k.
    pub got_pointer: Option<crate::ids::SymbolId>,
    /// What the platform-defined Arm relocations stand for.
    pub arm_targets: super::arch::arm::Targets,
}

impl Context {
    /// Whether an undefined weak symbol is 0 in a link of `arch` in
    /// `mode`, needing no dynamic relocation: every executable of the x86
    /// family, as in GNU ld's shared x86 backend
    /// (`UNDEFINED_WEAK_RESOLVED_TO_ZERO`, which covers PIEs too), and
    /// position-dependent ones of m68k, whose backend makes no dynamic
    /// relocation but copies in those.
    #[must_use]
    pub fn weak_zero(arch: Arch, mode: Mode) -> bool {
        mode.executable()
            && match arch {
                Arch::I386 | Arch::X32 | Arch::X86_64 => true,
                Arch::M68k => !mode.pic,
                _ => false,
            }
    }
}

/// Whether a relative relocation at `offset` of a section aligned to
/// `align` can go to `.relr.dyn`: its final address is certainly even, as
/// the format needs, only when the section's alignment makes the offset's
/// parity carry over (lld's rule).
#[must_use]
pub fn packable(align: u64, offset: u64) -> bool {
    align >= 2 && offset & 1 == 0
}

/// Properties of a relocation target that decisions depend on.
#[derive(Clone, Copy, Debug)]
struct Props {
    global: bool,
    preemptible: bool,
    shared: bool,
    defined: bool,
    absolute: bool,
    function: bool,
    local_ifunc: bool,
    undefined_weak: bool,
    tls: bool,
}

fn props(target: &Target, flags: SymbolFlags) -> Props {
    let global = target.global.is_some();
    let preemptible = global && flags.contains(PREEMPTIBLE);
    // One read of `st_info` answers both questions about the symbol's type;
    // it is in the input's symbol table, which is cold by now.
    let kind = target.raw.map_or(0, |r| r.kind());
    let section = matches!(target.def, Def::Section { .. });
    Props {
        global,
        preemptible,
        shared: matches!(target.def, Def::Shared(_)),
        defined: section
            || matches!(
                target.def,
                Def::Absolute(_) | Def::Common(_) | Def::Linker(_)
            ),
        absolute: matches!(target.def, Def::Absolute(_))
            || flags.contains(super::defined::ABSOLUTE),
        function: kind == STT_FUNC || kind == STT_GNU_IFUNC,
        local_ifunc: kind == STT_GNU_IFUNC && section && !preemptible,
        undefined_weak: matches!(target.def, Def::Undefined { weak: true }),
        tls: kind == STT_TLS,
    }
}

/// The classification context for a relocation against `target`.
#[must_use]
pub fn classify_context(context: &Context, target: &Target, flags: SymbolFlags) -> ClassifyContext {
    classify_context_of(context, &props(target, flags))
}

/// [`classify_context`] once the target's properties are known.
fn classify_context_of(context: &Context, p: &Props) -> ClassifyContext {
    let mode = context.mode;
    let tls = if context.keep_tls {
        TlsMode::Dynamic
    } else if !mode.dynamic {
        TlsMode::LocalExec
    } else if mode.shared {
        TlsMode::Dynamic
    } else if p.preemptible {
        TlsMode::InitialExec
    } else {
        TlsMode::LocalExec
    };
    ClassifyContext {
        relax_got: context.relax
            && p.defined
            && !p.preemptible
            && !p.local_ifunc
            && !(p.absolute && mode.pic),
        pic: mode.pic,
        tls,
        tls_ld: if mode.shared || context.keep_tls {
            TlsMode::Dynamic
        } else {
            TlsMode::LocalExec
        },
        code: false,
        tls_symbol: p.tls,
        through_plt: p.preemptible || p.local_ifunc,
    }
}

/// Lets GOT loads of an undefined weak symbol relax to the constant 0
/// ([`Context::weak_zero`]). Out of line and cold, so the relocation loops
/// of the other architectures do not carry it.
#[cold]
#[inline(never)]
fn relax_weak_zero(context: &Context, target: &Target, classify: &mut ClassifyContext) {
    // Only in a static position-dependent executable: a dynamic one keeps
    // the GOT entry, which it may still bind, and position-independent
    // code has no immediate to relax to (GNU ld does neither).
    if context.relax
        && !context.mode.dynamic
        && !context.mode.pic
        && matches!(target.def, Def::Undefined { weak: true })
    {
        classify.relax_got = true;
    }
}

/// Whether `rel` is an x86-64 `R_X86_64_PC32` or `R_X86_64_PLT32` against
/// an ordinary definition of this output: most relocations of a link are.
/// [`decide`] then says [`Kind::Pc`] of 32 bits whatever the output mode,
/// with no dynamic relocation, no needs and no problem, so the scan and the
/// writer do not ask it.
#[inline(always)]
#[must_use]
pub fn is_plain_pc32(arch: Arch, rel: &Relocation, target: &Target, flags: SymbolFlags) -> bool {
    use crate::elf::read::consts::x86_64::{R_X86_64_PC32, R_X86_64_PLT32};
    arch == Arch::X86_64
        && matches!(rel.r_type, R_X86_64_PC32 | R_X86_64_PLT32)
        && matches!(target.def, Def::Section { .. })
        && !flags.intersects(PREEMPTIBLE | UNBOUND_PLT)
        && !target.is_ifunc()
}

/// Decides how relocation `rel` of a section with flags `section_flags`
/// (contents `data`) against `target` is linked. `flags` are the global
/// symbol's flags (empty for locals).
///
/// # Errors
///
/// [`ClassifyError`] for unsupported relocations and unrecognized TLS code.
#[inline(always)]
pub fn decide<F: crate::elf::read::ElfFormat>(
    context: &Context,
    rel: &Relocation,
    data: &[u8],
    target: &Target,
    flags: SymbolFlags,
    section_flags: u64,
) -> Result<Decision, ClassifyError> {
    // Pointer tables are visited by the scan, the section writer and
    // the dynamic relocation writer. A pointer to a local definition
    // never needs instruction decoding, a GOT or a PLT. In a PIC image
    // the loader adds the load base, except for absolute symbols.
    if F::WORD_SIZE == 8
        && rel.r_type == context.arch.pointer_reloc()
        && matches!(target.def, Def::Section { .. })
        && !flags.contains(PREEMPTIBLE)
        && !target.is_ifunc()
    {
        let relative = section_flags & SHF_ALLOC != 0
            && context.mode.dynamic
            && context.mode.pic
            && !flags.contains(super::defined::ABSOLUTE);
        return Ok(Decision {
            class: Class::new(Kind::Abs, Width::W64),
            dynamic: if relative {
                Dynamic::Relative
            } else {
                Dynamic::None
            },
            text: relative && section_flags & SHF_WRITE == 0,
            flags: SymbolFlags::EMPTY,
            local: LocalNeed::None,
            tls_ld: false,
            problem: None,
        });
    }
    // GOTPCREL to an ordinary definition either relaxes in place or
    // requests an address slot. Neither case needs TLS or PLT analysis.
    if F::WORD_SIZE == 8
        && context.arch == Arch::X86_64
        && rel.r_type == crate::elf::read::consts::x86_64::R_X86_64_GOTPCREL
        && matches!(target.def, Def::Section { .. })
        && !target.is_ifunc()
    {
        let relax_code = section_flags & SHF_EXECINSTR != 0
            && context.relax
            && !(target.global.is_some() && flags.contains(PREEMPTIBLE))
            && !(context.mode.pic && flags.contains(super::defined::ABSOLUTE));
        let class = super::arch::x86_64::gotpcrel(data, rel.offset, rel.addend, relax_code);
        let slot = section_flags & SHF_ALLOC != 0 && class.kind == Kind::Got;
        return Ok(Decision {
            class,
            dynamic: Dynamic::None,
            text: false,
            flags: if slot && target.global.is_some() {
                SymbolFlags::NEEDS_GOT
            } else {
                SymbolFlags::EMPTY
            },
            local: if slot && target.global.is_none() {
                LocalNeed::Got
            } else {
                LocalNeed::None
            },
            tls_ld: false,
            problem: None,
        });
    }
    decide_general::<F>(context, rel, data, target, flags, section_flags)
}

#[inline(always)]
fn decide_general<F: crate::elf::read::ElfFormat>(
    context: &Context,
    rel: &Relocation,
    data: &[u8],
    target: &Target,
    flags: SymbolFlags,
    section_flags: u64,
) -> Result<Decision, ClassifyError> {
    // The target's properties are what both the classification context and
    // the decision below are made of: read the symbol once.
    let p = props(target, flags);
    let mut classify = classify_context_of(context, &p);
    classify.code = section_flags & SHF_EXECINSTR != 0;
    // Only ELF32 links can be i386 ones: for the other formats this is
    // gone at compile time, and costs their relocation loops nothing.
    if F::WORD_SIZE == 4 && context.weak_zero {
        relax_weak_zero(context, target, &mut classify);
    }
    // Arm has the only relocations whose meaning options choose.
    let r_type = if F::WORD_SIZE == 4 && context.arch.is_arm() {
        context.arm_targets.resolve(rel.r_type)
    } else {
        rel.r_type
    };
    let mut class = context
        .arch
        .classify(r_type, rel.addend, data, rel.offset, classify)?;
    if context.got_pointer.is_some() && target.global == context.got_pointer {
        class = super::arch::m68k::got_pointer(class);
    }
    let mode = context.mode;
    let mut decision = Decision {
        class,
        dynamic: Dynamic::None,
        text: false,
        flags: SymbolFlags::EMPTY,
        local: LocalNeed::None,
        tls_ld: false,
        problem: None,
    };
    if section_flags & SHF_ALLOC == 0 {
        return Ok(decision);
    }
    let need = |decision: &mut Decision, global: SymbolFlags, local: LocalNeed| {
        if p.global {
            decision.flags |= global;
        } else {
            decision.local = local;
        }
    };
    if p.local_ifunc && p.global {
        decision.flags |= NEEDS_IPLT;
    }
    if class.needs_got() {
        match class.slot {
            GotKind::Address => need(&mut decision, SymbolFlags::NEEDS_GOT, LocalNeed::Got),
            GotKind::TpOff => need(
                &mut decision,
                SymbolFlags::NEEDS_GOTTPOFF,
                LocalNeed::GotTpOff,
            ),
            GotKind::TlsGd => need(&mut decision, SymbolFlags::NEEDS_TLSGD, LocalNeed::TlsGd),
            GotKind::TlsDesc => need(
                &mut decision,
                SymbolFlags::NEEDS_TLSDESC,
                LocalNeed::TlsDesc,
            ),
            GotKind::TlsLd => decision.tls_ld = true,
            GotKind::DtpOff => need(&mut decision, NEEDS_GOTDTPOFF, LocalNeed::GotDtpOff),
        }
    }
    match class.kind {
        Kind::GdToIe | Kind::DescToIe => {
            need(
                &mut decision,
                SymbolFlags::NEEDS_GOTTPOFF,
                LocalNeed::GotTpOff,
            );
        }
        Kind::TpOff => {
            if mode.dynamic && (mode.shared || p.preemptible) {
                decision.problem = Some(Problem::LocalExecTls);
            }
        }
        Kind::Pc | Kind::Page => {
            // Whether the relocation is a call is asked only for the
            // symbols it matters for: most branch to a local definition.
            if p.preemptible {
                if context.arch.is_branch(rel.r_type) {
                    decision.flags |= SymbolFlags::NEEDS_PLT;
                } else {
                    direct_reference(&mut decision, context, p);
                }
            } else if p.undefined_weak && mode.dynamic && context.arch.is_branch(rel.r_type) {
                // Resolved to zero here, but GNU ld still gives a call
                // that is also checked through the GOT a `.plt.got` entry.
                decision.flags |= SymbolFlags::NEEDS_PLT;
            } else if unbound_call(context, &p, target) && context.arch.is_branch(rel.r_type) {
                decision.flags |= SymbolFlags::NEEDS_PLT | UNBOUND_PLT;
            }
        }
        // The GOT-relative address of a PLT entry (`R_390_PLTOFF*`): the
        // entry is needed as for a call, but its address escapes.
        Kind::GotRel if context.arch.is_branch(rel.r_type) => {
            if p.preemptible || (p.undefined_weak && mode.dynamic) {
                decision.flags |= SymbolFlags::NEEDS_PLT;
            }
            decision.flags |= SymbolFlags::ADDRESS_TAKEN;
        }
        // An inline PLT call loads the word the PLT entry would jump
        // through, so it needs the entry.
        Kind::PltSlotRel | Kind::PltSlot => {
            if p.preemptible {
                decision.flags |= SymbolFlags::NEEDS_PLT;
            }
        }
        Kind::Abs => {
            // An absolute value packed into an instruction is the low half
            // of a PC-relative pair (`adrp` plus `add`/`ldr`): it never
            // becomes a dynamic relocation, and the `adrp` half reports the
            // problem if there is one.
            // RISC-V label differences (`SET`, `SUB6`, `ULEB128`) are final
            // at link time too.
            match class.width {
                Width::Field(field) if !field.is_data() => return Ok(decision),
                Width::RiscV(field) if field.is_label_math() => return Ok(decision),
                _ => {}
            }
            if !mode.dynamic {
                return Ok(decision);
            }
            let writable = section_flags & SHF_WRITE != 0;
            // An ELF64 output's pointer is always `Width::W64`, so the
            // architecture is asked only in ELF32 links, where the answer
            // differs (`R_386_32`, `R_X86_64_32`, `R_ARM_ABS32`, …).
            let word = if F::WORD_SIZE == 8 {
                class.width == Width::W64
            } else {
                context.arch.is_word(class.width)
            };
            if word && p.preemptible && context.arch.binds_locally(rel.r_type) {
                // PowerPC64 `R_PPC64_ADDR64_LOCAL`: the local entry point
                // of the definition in this output, which needs one.
                if p.defined && !p.shared {
                    if mode.pic {
                        decision.dynamic = Dynamic::Relative;
                    }
                } else {
                    decision.problem = Some(Problem::NeedsPic);
                }
            } else if word {
                if !p.preemptible {
                    if mode.pic && (p.defined || !p.global) && !p.absolute {
                        decision.dynamic = Dynamic::Relative;
                    }
                } else if context.weak_zero && p.undefined_weak {
                    // GNU ld's x86 and m68k backends resolve an undefined weak
                    // symbol to 0 in an executable, with no dynamic
                    // relocation (crtbegin.o's `_ITM_*`).
                } else if mode.shared
                    || writable
                    || !p.shared
                    || (!context.copy_relocs
                        && !p.function
                        && matches!(context.arch, Arch::I386 | Arch::X32 | Arch::X86_64))
                {
                    // On x86, a full-width pointer to imported data can
                    // keep a loader relocation even in a read-only section.
                    // The normal DT_TEXTREL and -z text rules apply.
                    decision.dynamic = Dynamic::Symbolic(DynKind::Abs64);
                    decision.flags |= SymbolFlags::NEEDS_DYNSYM;
                } else {
                    direct_reference(&mut decision, context, p);
                }
            } else if p.preemptible {
                if mode.shared {
                    decision.problem = Some(Problem::NeedsPic);
                } else {
                    direct_reference(&mut decision, context, p);
                }
            } else if mode.pic && !p.absolute && (p.defined || !p.global) {
                decision.problem = Some(Problem::NeedsPic);
            }
            decision.text = decision.dynamic != Dynamic::None && !writable;
        }
        Kind::PltOff => {
            if p.preemptible {
                decision.flags |= SymbolFlags::NEEDS_PLT;
            } else {
                decision.problem = Some(Problem::NoPltEntry);
            }
        }
        // The GOT base (PowerPC64 `R_PPC64_TOC`) is an address of the
        // output: relative in position-independent output.
        Kind::GotBase if mode.pic && class.width == Width::W64 => {
            decision.dynamic = Dynamic::Relative;
            decision.text = section_flags & SHF_WRITE == 0;
        }
        _ => {}
    }
    Ok(decision)
}

/// Whether a call to `target` gets a PLT entry that nothing binds
/// ([`UNBOUND_PLT`]): a symbol left undefined (`--unresolved-symbols`) and
/// not weak, called from a PIE of the x86 family.
fn unbound_call(context: &Context, p: &Props, target: &Target) -> bool {
    let mode = context.mode;
    p.global
        && mode.dynamic
        && mode.pic
        && !mode.shared
        && !p.preemptible
        && matches!(target.def, Def::Undefined { weak: false })
        && matches!(context.arch, Arch::I386 | Arch::X32 | Arch::X86_64)
}

/// A non-GOT, non-PLT reference to a preemptible symbol from an executable
/// (or an error from a shared object).
fn direct_reference(decision: &mut Decision, context: &Context, p: Props) {
    if context.mode.shared {
        decision.problem = Some(Problem::NeedsPic);
    } else if p.shared {
        if p.function && context.arch == Arch::Ppc64Be {
            // ELFv1: the address of a function is that of its descriptor
            // in the library, which only a dynamic relocation in writable
            // data can supply; a PLT entry's code is not a function
            // address. (GNU ld copies the descriptor, with a warning.)
            decision.problem = Some(Problem::NeedsPic);
        } else if p.function {
            decision.flags |= SymbolFlags::NEEDS_PLT | SymbolFlags::NEEDS_CANONICAL_PLT;
        } else if context.copy_relocs {
            decision.flags |= SymbolFlags::NEEDS_COPY_RELOC;
        } else {
            decision.problem = Some(Problem::NoCopyReloc);
        }
    } else if !p.undefined_weak {
        decision.problem = Some(Problem::NeedsPic);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{LinkOptions, OutputKind};
    use crate::elf::read::{Elf64Be, Elf64Le, ElfFormat, RawSymbol};
    use crate::ids::SymbolId;

    #[test]
    fn pointer_tables_match_full_relocation_decisions() {
        for arch in [
            Arch::X86_64,
            Arch::AArch64,
            Arch::Ppc64,
            Arch::RiscV64,
            Arch::LoongArch64,
        ] {
            check_pointers::<Elf64Le>(arch);
        }
        for arch in [Arch::Ppc64Be, Arch::S390x] {
            check_pointers::<Elf64Be>(arch);
        }
    }

    #[test]
    fn gotpcrel_matches_full_relocation_decisions() {
        for kind in [
            OutputKind::Shared,
            OutputKind::Pie,
            OutputKind::StaticExecutable,
        ] {
            let options = LinkOptions {
                kind,
                ..LinkOptions::default()
            };
            let mode = Mode::new(&options, true);
            let mut context = Context {
                mode,
                relax: true,
                copy_relocs: true,
                split_addresses: [false; 2],
                keep_tls: false,
                arch: Arch::X86_64,
                weak_zero: Context::weak_zero(Arch::X86_64, mode),
                got_pointer: None,
                arm_targets: super::super::arch::arm::Targets::new(&options),
            };
            for (global, flags) in [
                (None, SymbolFlags::EMPTY),
                (Some(SymbolId::new(1)), SymbolFlags::EMPTY),
                (Some(SymbolId::new(1)), PREEMPTIBLE),
                (Some(SymbolId::new(1)), super::super::defined::ABSOLUTE),
            ] {
                let target = Target {
                    global,
                    def: Def::Section {
                        file: 1,
                        section: 1,
                        value: 16,
                    },
                    raw: Some(RawSymbol::default()),
                };
                for section in [0, SHF_ALLOC, SHF_ALLOC | SHF_EXECINSTR] {
                    for (bytes, addend) in [
                        (&[0x8b, 0x05][..], -4),
                        (&[0xff, 0x15], -4),
                        (&[0x8b, 0x05], 0),
                        (&[], -4),
                    ] {
                        let rel = Relocation {
                            r_type: crate::elf::read::consts::x86_64::R_X86_64_GOTPCREL,
                            offset: bytes.len() as u64,
                            addend,
                            ..Relocation::default()
                        };
                        for relax in [true, false] {
                            context.relax = relax;
                            assert_eq!(
                                decide::<Elf64Le>(&context, &rel, bytes, &target, flags, section),
                                decide_general::<Elf64Le>(
                                    &context, &rel, bytes, &target, flags, section
                                ),
                                "{kind:?} flags={flags:?} section={section} bytes={bytes:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    fn check_pointers<F: ElfFormat>(arch: Arch) {
        let rel = Relocation {
            r_type: arch.pointer_reloc(),
            addend: -1,
            ..Relocation::default()
        };
        for kind in [
            OutputKind::Executable,
            OutputKind::Shared,
            OutputKind::Pie,
            OutputKind::StaticExecutable,
        ] {
            let options = LinkOptions {
                kind,
                ..LinkOptions::default()
            };
            let mode = Mode::new(&options, true);
            let context = Context {
                mode,
                relax: true,
                copy_relocs: true,
                split_addresses: [false; 2],
                keep_tls: false,
                arch,
                weak_zero: Context::weak_zero(arch, mode),
                got_pointer: None,
                arm_targets: super::super::arch::arm::Targets::new(&options),
            };
            for section in [0, SHF_ALLOC, SHF_ALLOC | SHF_WRITE] {
                for info in [STT_FUNC, STT_GNU_IFUNC, STT_TLS, 0] {
                    for flags in [
                        SymbolFlags::EMPTY,
                        PREEMPTIBLE,
                        super::super::defined::ABSOLUTE,
                    ] {
                        let target = Target {
                            global: Some(SymbolId::new(1)),
                            def: Def::Section {
                                file: 1,
                                section: 1,
                                value: 16,
                            },
                            raw: Some(RawSymbol {
                                st_info: info,
                                ..RawSymbol::default()
                            }),
                        };
                        assert_eq!(
                            decide::<F>(&context, &rel, &[], &target, flags, section),
                            decide_general::<F>(&context, &rel, &[], &target, flags, section),
                            "{arch:?} {kind:?} flags={flags:?} section={section} info={info}"
                        );
                    }
                }
            }
        }
    }
}
