//! PowerPC64 ELFv1 "dot" symbols.
//!
//! Compilers before GCC 4 (and GCC's `-mcall-aixdesc`) gave a function two
//! global symbols: `name`, its descriptor in `.opd`, and `.name`, its code,
//! which calls refer to. Current ones write only `name`. Dynamic linking
//! knows descriptors only, and the two kinds of object can meet in one
//! link, so, as in GNU ld:
//!
//! - a `.name` nothing defines is the code of `name`, when that is a
//!   function in an object or a shared library ([`bind`]; an object's
//!   descriptor is followed in [`Refs::global_target`]);
//! - a call to `.name` goes through the PLT when `name` is preemptible, and
//!   the PLT entry is `name`'s ([`called`]);
//! - `.name` is never preempted by itself, and is only exported along with
//!   a descriptor ([`settle`]).

#![deny(clippy::arithmetic_side_effects)]

use rayon::prelude::*;

use crate::elf::dso::{REF_REGULAR, REF_REGULAR_STRONG};
use crate::elf::export::{FORCED_LOCAL, PREEMPTIBLE};
use crate::elf::inputs::ElfInput;
use crate::elf::read::ElfFormat;
use crate::elf::read::consts::{STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE};
use crate::elf::refs::{Def, LINKER_FILE, Refs, Target};
use crate::ids::SymbolId;
use crate::symbols::{Definition, DefinitionKind, SymbolFlags, SymbolName, SymbolTable};

use super::ppc64_elfv1::OPD_SECTION;

/// A dot symbol, and the symbol of its function's descriptor.
#[derive(Clone, Copy, Debug)]
pub struct Pair {
    code: SymbolId,
    descriptor: SymbolId,
    /// Nothing defines the dot symbol itself.
    implied: bool,
}

/// The name of the descriptor of the function whose code `name` is, if
/// `name` is a dot symbol's.
fn descriptor_name<'a>(name: &SymbolName<'a>) -> Option<&'a [u8]> {
    let rest = name.bytes().strip_prefix(b".")?;
    (name.version().is_none() && !rest.is_empty() && name.bytes() != b".TOC.").then_some(rest)
}

/// Whether `id` names a dot symbol.
#[must_use]
pub fn is_dot(symbols: &SymbolTable<'_>, id: SymbolId) -> bool {
    descriptor_name(&symbols.name(id)).is_some()
}

/// Whether `definition` is that of a function descriptor: in an object's
/// `.opd`, or a function of a shared library (whose type may be missing:
/// assemblers do not give descriptors one)
fn is_descriptor<F: ElfFormat>(files: &[ElfInput<'_, F>], definition: &Definition) -> bool {
    if definition.file == LINKER_FILE {
        return false;
    }
    let Some(file) = files.get(definition.file.index()) else {
        return false;
    };
    let index = definition.index as usize;
    if let Some(shared) = &file.shared {
        return shared
            .symbols
            .get(index)
            .and_then(|&index| shared.elf.symbols().get_raw(index as usize))
            .is_some_and(|raw| matches!(raw.kind(), STT_FUNC | STT_GNU_IFUNC | STT_NOTYPE));
    }
    let section = || {
        let object = file.object.as_ref()?;
        let index = index.checked_add(object.first_global)?;
        let symbols = object.elf.symbols();
        let raw = symbols.get_raw(index)?;
        match symbols.section_of(index, &raw)? {
            crate::elf::read::SectionIndex::Section(section) => object.section(section),
            _ => None,
        }
    };
    section().is_some_and(|section| section.name == OPD_SECTION)
}

/// Whether `definition` is a function in an object.
fn is_function<F: ElfFormat>(files: &[ElfInput<'_, F>], definition: &Definition) -> bool {
    let raw = || {
        let object = files.get(definition.file.index())?.object.as_ref()?;
        let index = (definition.index as usize).checked_add(object.first_global)?;
        object.elf.symbols().get_raw(index)
    };
    definition.file != LINKER_FILE && raw().is_some_and(|raw| raw.kind() == STT_FUNC)
}

/// Pairs the dot symbols of the link with their descriptors', and defines
/// those nothing defines as their descriptors are; see the [module
/// documentation](self). Runs after resolution and before anything looks
/// at definitions.
pub fn bind<F: ElfFormat>(files: &[ElfInput<'_, F>], symbols: &mut SymbolTable<'_>) -> Vec<Pair> {
    let dots: Vec<SymbolId> = {
        let symbols = &*symbols;
        (0..symbols.len())
            .into_par_iter()
            .map(SymbolId::new)
            .filter(|&id| is_dot(symbols, id))
            .collect()
    };
    let mut pairs = Vec::new();
    for code in dots {
        let Some(name) = descriptor_name(&symbols.name(code)) else {
            continue;
        };
        let definition = symbols.definition(code);
        let undefined = matches!(
            definition.kind,
            DefinitionKind::Undefined | DefinitionKind::Lazy
        );
        if !undefined
            && definition.kind != DefinitionKind::Shared
            && !is_function(files, &definition)
        {
            // A section's or a variable's name that starts with a dot.
            continue;
        }
        // The descriptor may be undefined too, in a shared object: then the
        // dynamic linker looks for it, so it needs a symbol.
        let descriptor = symbols.intern(SymbolName::new(name));
        let found = symbols.definition(descriptor);
        if undefined && is_descriptor(files, &found) {
            symbols.replace_definition(code, &found);
        }
        let referenced = symbols.flags(code) & SymbolFlags::REFERENCED;
        if (undefined || definition.kind == DefinitionKind::Shared) && !referenced.is_empty() {
            symbols.set_flags(descriptor, referenced);
        }
        pairs.push(Pair {
            code,
            descriptor,
            implied: undefined,
        });
    }
    pairs
}

/// Settles, once exports are planned, which of each pair is dynamic: calls
/// to undefined dot symbols are references to the descriptor's symbol, and
/// a dot symbol defined here follows its descriptor.
pub fn settle(symbols: &SymbolTable<'_>, pairs: &[Pair]) {
    pairs.par_iter().for_each(
        |&Pair {
             code,
             descriptor,
             implied,
         }| {
            match symbols.definition_kind(code) {
                DefinitionKind::Undefined | DefinitionKind::Lazy | DefinitionKind::Shared => {
                    let references = symbols.flags(code) & (REF_REGULAR | REF_REGULAR_STRONG);
                    symbols.set_flags(descriptor, references);
                }
                _ => {
                    symbols.clear_flags(code, PREEMPTIBLE);
                    let flags = symbols.flags(code);
                    let exported = symbols.flags(descriptor).contains(SymbolFlags::EXPORTED);
                    if implied || flags.contains(SymbolFlags::EXPORTED) && !exported {
                        // GNU ld hides a code symbol that has no descriptor,
                        // and one it made.
                        symbols.clear_flags(code, SymbolFlags::EXPORTED);
                        symbols.set_flags(code, FORCED_LOCAL);
                    }
                }
            }
        },
    );
}

/// The function a call to `target` is for: the preemptible descriptor's
/// symbol when `target` is a dot symbol that has one, so that the call goes
/// through its PLT entry; `target` otherwise.
#[inline]
#[must_use]
pub fn called<F: ElfFormat>(refs: &Refs<'_, '_, F>, target: Target) -> Target {
    match target.global {
        Some(id) if refs.symbols.name(id).bytes().first() == Some(&b'.') => {
            preemptible_descriptor(refs, id, &target).unwrap_or(target)
        }
        _ => target,
    }
}

#[cold]
fn preemptible_descriptor<F: ElfFormat>(
    refs: &Refs<'_, '_, F>,
    code: SymbolId,
    target: &Target,
) -> Option<Target> {
    let name = descriptor_name(&refs.symbols.name(code))?;
    let descriptor = refs.symbols.lookup(&SymbolName::new(name))?;
    if !refs.symbols.flags(descriptor).contains(PREEMPTIBLE) {
        return None;
    }
    let definition = refs.symbols.definition(descriptor);
    let undefined = matches!(
        definition.kind,
        DefinitionKind::Undefined | DefinitionKind::Lazy
    );
    if undefined {
        // Code without a descriptor is not a function anything can preempt.
        if matches!(target.def, Def::Section { .. }) {
            return None;
        }
    } else if !is_descriptor(refs.files, &definition) {
        return None;
    }
    let weak = matches!(target.def, Def::Undefined { weak: true });
    Some(refs.global_target(descriptor, weak))
}
