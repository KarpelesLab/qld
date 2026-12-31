//! `-z rewrite-endbr` (x86-64): functions nothing calls indirectly lose
//! their landing pads.
//!
//! With Intel CET's indirect branch tracking, an indirect call or jump must
//! land on an `endbr64`. Compilers start every global function with one, as
//! another object may take its address; the linker knows whether one does.
//! As in mold, the `endbr64` a global function starts with becomes a `nop`
//! of the same size unless
//!
//! - an allocated section refers to the function other than by a direct
//!   call or jump,
//! - the symbol is in the dynamic symbol table, or
//! - the function is the entry point, `DT_INIT` or `DT_FINI`.
//!
//! References are compared by address, so aliases, symbols assigned from
//! the function and functions folded into it count. Where a reference does
//! not say which address it means (a section symbol plus an addend that
//! includes the distance to the end of an instruction), every landing pad it
//! may mean stays. File-local functions keep theirs.

use hashbrown::HashMap;
use rayon::prelude::*;

use crate::ids::SectionId;
use crate::symbols::{SymbolFlags, SymbolName};

use super::arch::Arch;
use super::object::SectionKind;
use super::read::consts::x86_64::{R_X86_64_PC32, R_X86_64_PLT32};
use super::read::consts::{SHF_ALLOC, SHF_EXECINSTR, STT_FUNC, STT_GNU_IFUNC};
use super::refs::Def;
use super::write::WriteInput;

const ENDBR64: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfa];
/// `nopl 0(%rax)`.
const NOP: [u8; 4] = [0x0f, 0x1f, 0x40, 0x00];

/// How far past `S + A` the target of a PC-relative reference may be: the
/// field is relative to the end of the instruction, 4 bytes after it or as
/// many as 8 with an immediate operand.
const PC_BIAS: u64 = 8;

/// The landing pads to remove, as section offsets, sorted.
#[derive(Clone, Debug, Default)]
pub struct Unneeded(Vec<(SectionId, u64)>);

impl Unneeded {
    /// Replaces the landing pads of section `id`, whose contents `out` are.
    pub fn apply(&self, id: SectionId, out: &mut [u8]) {
        let start = self.0.partition_point(|(section, _)| *section < id);
        for (_, offset) in self
            .0
            .iter()
            .skip(start)
            .take_while(|(section, _)| *section == id)
        {
            let slot = usize::try_from(*offset)
                .ok()
                .and_then(|at| out.get_mut(at..at.checked_add(ENDBR64.len())?));
            if let Some(slot) = slot
                && slot == ENDBR64
            {
                slot.copy_from_slice(&NOP);
            }
        }
    }
}

/// Finds the landing pads `-z rewrite-endbr` removes; none without the
/// option or for another architecture.
pub fn unneeded<F: super::read::ElfFormat>(input: &WriteInput<'_, '_, '_, F>) -> Unneeded {
    let addresses = input.addresses;
    if !input.options.rewrite_endbr || input.context.arch != Arch::X86_64 {
        return Unneeded::default();
    }
    let refs = &addresses.refs;
    let ids: Vec<_> = refs.symbols.ids().collect();
    // Address of each global function that starts with a landing pad.
    let mut pads: Vec<(u64, SectionId, u64)> = ids
        .par_iter()
        .filter_map(|&id| {
            let target = refs.global_target(id, false);
            let Def::Section {
                file,
                section,
                value,
            } = target.def
            else {
                return None;
            };
            if target.raw?.kind() != STT_FUNC {
                return None;
            }
            let object = refs.files.get(file)?.object.as_ref()?;
            let header = object.section(section)?;
            let code = SHF_ALLOC | SHF_EXECINSTR;
            if header.header.sh_flags & code != code {
                return None;
            }
            let at = usize::try_from(value).ok()?;
            let bytes = object.section_data(header).ok()?;
            if bytes.get(at..at.checked_add(ENDBR64.len())?)? != ENDBR64 {
                return None;
            }
            let section_id = refs.sections.resolve(refs.sections.id(file, section)?)?;
            Some((
                addresses.section_address(section_id)?.checked_add(value)?,
                section_id,
                value,
            ))
        })
        .collect();
    pads.sort_unstable();
    pads.dedup();

    // The addresses that need one, as ranges.
    let mut wanted: Vec<(u64, u64)> = Vec::new();
    let mut want = |address: u64| wanted.push((address, address));
    want(input.entry);
    for name in [
        input.options.init.as_deref().unwrap_or("_init"),
        input.options.fini.as_deref().unwrap_or("_fini"),
    ] {
        if let Some(id) = refs.symbols.lookup(&SymbolName::new(name.as_bytes()))
            && let Some(&address) = addresses.globals.get(id.index())
        {
            want(address);
        }
    }
    for &id in &ids {
        let exported = refs.symbols.flags(id).contains(SymbolFlags::EXPORTED);
        if exported && let Some(&address) = addresses.globals.get(id.index()) {
            want(address);
        }
    }
    let referenced: Vec<Vec<(u64, u64)>> = (0..refs.files.len())
        .into_par_iter()
        .map(|file| file_references(input, file, &pads))
        .collect();
    wanted.extend(referenced.into_iter().flatten());

    let mut keep: HashMap<u64, (), foldhash::fast::FixedState> =
        HashMap::with_hasher(foldhash::fast::FixedState::with_seed(0x656e_6462));
    for (low, high) in wanted {
        let start = pads.partition_point(|(address, ..)| *address < low);
        for (address, ..) in pads.iter().skip(start).take_while(|(a, ..)| *a <= high) {
            keep.insert(*address, ());
        }
    }
    let mut unneeded: Vec<(SectionId, u64)> = pads
        .into_iter()
        .filter(|(address, ..)| !keep.contains_key(address))
        .map(|(_, id, offset)| (id, offset))
        .collect();
    unneeded.sort_unstable();
    Unneeded(unneeded)
}

/// The address ranges the allocated sections of `file` refer to other than
/// by direct branches, and those of its IFUNC resolvers, as far as they hold
/// one of `pads`.
fn file_references<F: super::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    file: usize,
    pads: &[(u64, SectionId, u64)],
) -> Vec<(u64, u64)> {
    let addresses = input.addresses;
    let refs = &addresses.refs;
    let mut found = Vec::new();
    let Some(object) = refs.files.get(file).and_then(|f| f.object.as_ref()) else {
        return found;
    };
    let Some(targets) = refs.for_file(file) else {
        return found;
    };
    let mut add = |low: u64, high: u64| {
        let start = pads.partition_point(|(address, ..)| *address < low);
        if pads
            .get(start)
            .is_some_and(|(address, ..)| *address <= high)
        {
            found.push((low, high));
        }
    };
    // The dynamic linker, or the startup code, calls IFUNC resolvers.
    let symbols = object.elf.symbols();
    for index in 0..symbols.len() {
        if symbols
            .get_raw(index)
            .is_some_and(|raw| raw.kind() == STT_GNU_IFUNC)
            && let Some(Def::Section {
                file,
                section,
                value,
            }) = targets.target(index).map(|t| t.def)
            && let Some(address) = addresses.section_offset_address(file, section, value)
        {
            add(address, address);
        }
    }
    for (index, section) in object.sections.iter().enumerate() {
        let index = u32::try_from(index).unwrap_or(u32::MAX);
        if section.relocs == 0
            || section.header.sh_flags & SHF_ALLOC == 0
            || section.kind == SectionKind::EhFrame
            || !refs.sections.is_live_in(file, index)
        {
            continue;
        }
        let relocations = object
            .section(section.relocs)
            .and_then(|r| {
                object
                    .elf
                    .relocation_section(section.relocs, &r.header)
                    .ok()
            })
            .flatten();
        let Some(relocations) = relocations.map(|r| r.relocations) else {
            continue;
        };
        let data = object.section_data(section).unwrap_or(&[]);
        for rel in (0..relocations.len()).filter_map(|i| relocations.get(i)) {
            if is_direct_branch(data, rel.r_type, rel.offset) {
                continue;
            }
            let Some(target) = targets.target(rel.symbol as usize) else {
                continue;
            };
            let addend = rel.addend;
            if let Some((address, addend)) = addresses.symbol_address(&target, addend) {
                if !target.is_section_symbol() {
                    add(address, address);
                }
                let low = address.wrapping_add_signed(addend);
                add(low, low.saturating_add(PC_BIAS));
            }
        }
    }
    found
}

/// Whether the relocation at `offset` is the operand of a `call`, `jmp` or
/// `jcc`. The opcode decides: `lea f@PLT(%rip)` and `.long f@PLT - .` have
/// the relocation type of a call.
fn is_direct_branch(data: &[u8], r_type: u32, offset: u64) -> bool {
    if !matches!(r_type, R_X86_64_PLT32 | R_X86_64_PC32) {
        return false;
    }
    let before = |back: usize| {
        let at = usize::try_from(offset).ok()?.checked_sub(back)?;
        data.get(at).copied()
    };
    match before(1) {
        Some(0xe8 | 0xe9) => true,
        Some(0x80..=0x8f) => before(2) == Some(0x0f),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_branches_by_opcode() {
        const PLT32: u32 = 4;
        assert!(is_direct_branch(&[0xe8, 0, 0, 0, 0], PLT32, 1));
        assert!(is_direct_branch(&[0x0f, 0x85, 0, 0, 0, 0], PLT32, 2));
        // lea f@PLT(%rip), %rax
        assert!(!is_direct_branch(&[0x48, 0x8d, 0x05, 0, 0, 0, 0], PLT32, 3));
        // A data word.
        assert!(!is_direct_branch(&[0, 0, 0, 0], PLT32, 0));
        assert!(!is_direct_branch(&[0xe8], PLT32, u64::MAX));
    }

    #[test]
    fn landing_pads_become_nops() {
        let id = SectionId::from_u32(7);
        let pads = Unneeded(vec![(id, 4), (id, 100)]);
        let mut code = [ENDBR64, ENDBR64].concat();
        pads.apply(id, &mut code);
        assert_eq!(code, [ENDBR64, NOP].concat());
        pads.apply(SectionId::from_u32(8), &mut code);
        assert_eq!(code, [ENDBR64, NOP].concat());
    }
}
