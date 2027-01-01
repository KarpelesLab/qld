//! Synthetic sections (pipeline stage 9): GOT and TLS GOT entries, PLTs,
//! `.got.plt`, copy relocation space, the dynamic relocations they need,
//! `.interp`, `.note.gnu.build-id`, `.note.gnu.property`, the linker's
//! `.comment` string and `.eh_frame_hdr`. The dynamic symbol table and its
//! companions are planned by [`super::dynsym`].
//!
//! Planning happens before layout and fixes every size. Contents are written
//! after layout, from final addresses.
//!
//! Entries are generic over what needs them: global symbols (by
//! [`SymbolId`], from the scan's flags) and local symbols (by file and
//! symbol index). The `.got` holds, in order: address entries, TLS
//! module/offset pairs, thread pointer offsets, TLS descriptor pairs, and the
//! module-local TLS pair.
//!
//! **PLT.** A static executable has only IFUNC stubs in `.plt` (with their
//! `.got.plt` slots and `IRELATIVE` relocations in `.rela.plt`). A dynamic
//! output follows GNU ld: `.plt` starts with the lazy-binding header, then
//! one entry per called preemptible function and per IFUNC; with IBT, the
//! entries that code jumps to are in `.plt.sec`. A preemptible function
//! that also has a GOT entry is called through `.plt.got`, which jumps
//! through that GOT entry and needs no `JUMP_SLOT` relocation. A call to a
//! symbol left undefined in an x86 PIE has an entry that stays zero, as in
//! GNU ld ([`super::reloc::UNBOUND_PLT`]).

#![deny(clippy::arithmetic_side_effects)]

use rayon::prelude::*;

use crate::args::{BuildId, FeatureMark, LandingPads, LinkOptions};
use crate::diag::{Diagnostic, DiagnosticSink};
use crate::elf::read::consts::{
    GNU_PROPERTY_1_NEEDED, GNU_PROPERTY_1_NEEDED_INDIRECT_EXTERN_ACCESS,
    GNU_PROPERTY_AARCH64_FEATURE_1_AND, GNU_PROPERTY_AARCH64_FEATURE_1_BTI,
    GNU_PROPERTY_AARCH64_FEATURE_1_GCS, GNU_PROPERTY_MEMORY_SEAL, GNU_PROPERTY_X86_FEATURE_1_AND,
    GNU_PROPERTY_X86_FEATURE_1_IBT, GNU_PROPERTY_X86_FEATURE_1_LAM_U48,
    GNU_PROPERTY_X86_FEATURE_1_LAM_U57, GNU_PROPERTY_X86_FEATURE_1_SHSTK,
    GNU_PROPERTY_X86_FEATURE_2_NEEDED, GNU_PROPERTY_X86_FEATURE_2_USED,
    GNU_PROPERTY_X86_ISA_1_NEEDED, GNU_PROPERTY_X86_ISA_1_USED, NT_GNU_BUILD_ID,
    NT_GNU_PROPERTY_TYPE_0,
};
use crate::ids::SymbolId;
use crate::output::build_id::build_id_size;
use crate::symbols::SymbolFlags;

use super::arch::{Arch, DynKind, PltFlags};
use super::export::{Mode, PREEMPTIBLE};
use super::inputs::ElfInput;
use super::positions::Positions;
use super::refs::{Def, Refs};
use super::rules::Synthetic;
use super::scan::{NEEDS_IPLT, ScanResult};

/// A GOT or PLT entry owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Owner {
    /// A global symbol.
    Global(SymbolId),
    /// Local symbol `symbol` of file `file`.
    Local {
        /// The file.
        file: u32,
        /// The symbol index.
        symbol: u32,
    },
}

/// Entries of one table, globals first (by ID), then locals (by file and
/// index).
#[derive(Debug, Default)]
pub struct EntryList {
    globals: Vec<SymbolId>,
    positions: Positions,
    locals: Vec<(u32, u32)>,
}

impl EntryList {
    fn new(globals: Vec<SymbolId>, locals: Vec<(u32, u32)>) -> Self {
        let positions = Positions::build(&globals, SymbolId::as_u32);
        Self {
            globals,
            positions,
            locals,
        }
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.globals.len().saturating_add(self.locals.len())
    }

    /// Whether there are no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Index of the entry for `owner`.
    #[must_use]
    pub fn index(&self, owner: Owner) -> Option<usize> {
        match owner {
            Owner::Global(id) => self.positions.find(&self.globals, id, SymbolId::as_u32),
            Owner::Local { file, symbol } => self
                .locals
                .binary_search(&(file, symbol))
                .ok()
                .and_then(|i| i.checked_add(self.globals.len())),
        }
    }

    /// All entries, in order.
    pub fn iter(&self) -> impl Iterator<Item = Owner> + '_ {
        self.globals.iter().map(|&id| Owner::Global(id)).chain(
            self.locals
                .iter()
                .map(|&(file, symbol)| Owner::Local { file, symbol }),
        )
    }
}

pub use super::arch::GotKind;

/// A space reserved in the executable for a copy relocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyReloc {
    /// The symbol.
    pub symbol: SymbolId,
    /// Offset in its block (`.bss` or `.data.rel.ro`).
    pub offset: u64,
    /// Size.
    pub size: u64,
    /// In the read-only block.
    pub relro: bool,
}

/// The planned synthetic sections.
#[derive(Debug, Default)]
pub struct Synth {
    /// The architecture, chosen once per link.
    pub arch: Arch,
    /// The output mode.
    pub mode: Option<Mode>,
    /// Address GOT entries.
    pub got: EntryList,
    /// TLS module/offset pairs.
    pub tlsgd: EntryList,
    /// Thread pointer offset entries.
    pub gottpoff: EntryList,
    /// TLS descriptor pairs.
    pub tlsdesc: EntryList,
    /// Module-relative TLS offset entries (PowerPC64 `GOT_DTPREL16_*`),
    /// after the module-local pair.
    pub gotdtpoff: EntryList,
    /// Whether the module-local TLS pair exists.
    pub tlsld: bool,
    /// IFUNC symbols, each with a PLT stub, a `.got.plt` slot and an
    /// `IRELATIVE` relocation.
    pub iplt: EntryList,
    /// Preemptible functions called through `.plt` (dynamic outputs), and
    /// unbound calls ([`super::reloc::UNBOUND_PLT`]).
    pub plt: EntryList,
    /// PowerPC64 ELFv2: the functions of `plt` and `iplt` whose address is
    /// that of a global entry stub ([`Arch::global_entry_size`]), after the
    /// call stubs.
    pub global_entries: EntryList,
    /// Preemptible functions called through `.plt.got`.
    pub plt_got: EntryList,
    /// Copy relocations, sorted by symbol.
    pub copies: Vec<CopyReloc>,
    /// Symbols that share a copy relocation (an index into `copies`),
    /// sorted by symbol.
    pub copy_aliases: Vec<(SymbolId, usize)>,
    /// Size and alignment of the copy relocation block in `.bss`.
    pub dynbss: (u64, u64),
    /// Size and alignment of the copy relocation block in `.data.rel.ro`.
    pub dynrelro: (u64, u64),
    /// IBT-enabled PLT (x86-64), or BTI-enabled PLT header (AArch64).
    pub ibt: bool,
    /// AArch64 `-z pac-plt`: PLT entries authenticate what they load.
    pub pac_plt: bool,
    /// Reserved words at the start of `.got.plt`.
    pub got_plt_reserved: u64,
    /// Reserved words at the start of `.got`: PowerPC64's link-time TOC
    /// pointer, or s390x's three words for the dynamic linker when `.got`
    /// comes before `.got.plt`.
    pub got_header: u64,
    /// `-z now`, which puts `.got.plt` at the start of `.got` (so on
    /// s390x the dynamic linker's words go there, not into `.got`).
    pub bind_now: bool,
    /// m68k `--got=`: the shape of the GOT.
    pub got_type: crate::args::GotType,
    /// m68k: where each GOT entry is, which there depends on the code that
    /// uses it ([`super::arch::m68k_got`]). The lists above still say what
    /// entries there are.
    pub m68k_got: Option<Box<super::arch::m68k_got::Plan>>,
    /// m68k: the PLT form of the output's processor.
    pub m68k_plt: super::arch::m68k::PltForm,
    /// Arm `--long-plt`.
    pub long_plt: bool,
    /// Dynamic relocations in `.rela.dyn` that come from GOT entries and
    /// copy relocations, `(relative, other)`.
    pub got_dyn_relocs: (u64, u64),
    /// Dynamic relocations of input sections, `(relative, symbolic)`.
    pub section_dyn_relocs: (u64, u64),
    /// Relative relocations of input sections that `.relr.dyn` can hold.
    pub section_packable: u64,
    /// Relative relocations go to `.relr.dyn` (`-z pack-relative-relocs`
    /// in position-independent output).
    pub relr: bool,
    /// Use the pre-standard Android RELR section type and dynamic tags.
    pub android_relr_tags: bool,
    /// Output binding policy for STB_GNU_UNIQUE.
    pub no_gnu_unique: bool,
    /// The planned size of `.relr.dyn`, fixed by the layout loop.
    pub relr_size: u64,
    /// Size of the build-id, if one is written.
    pub build_id: Option<u64>,
    /// The Android heap and stack tagging request, if enabled.
    pub memtag: Option<super::arch::aarch64::Memtag>,
    /// The `.note.gnu.property` contents, if any.
    pub property_note: Option<Vec<u8>>,
    /// Non-allocated AArch64 .ARM.attributes, including feature AND bits.
    pub aarch64_attributes: Option<Vec<u8>>,
    /// Whether `.eh_frame_hdr` is written.
    pub eh_frame_hdr: bool,
    /// Number of FDEs in `.eh_frame_hdr`.
    pub fde_count: u64,
    /// Whether `.eh_frame` gets a terminator.
    pub eh_frame_end: bool,
    /// Common block size and alignment.
    pub common: (u64, u64),
    /// Thread-local common block size and alignment.
    pub tls_common: (u64, u64),
    /// The program interpreter, NUL-terminated, if `.interp` is written.
    pub interp: Option<Vec<u8>>,
    /// Sizes and alignments of the dynamic linking sections planned by
    /// [`super::dynsym`].
    pub dynamic_sizes: Vec<(Synthetic, u64, u64)>,
    /// Number of `.gnu.version_r` file entries (`sh_info`).
    pub verneed_count: u64,
    /// Number of `.gnu.version_d` entries (`sh_info`).
    pub verdef_count: u64,
    /// RISC-V: the merged `.riscv.attributes`.
    pub riscv_attributes: Option<super::arch::riscv::attributes::Output>,
    /// RISC-V, dynamic outputs: the symbols an object marks
    /// `STO_RISCV_VARIANT_CC`, sorted
    /// ([`super::arch::riscv::variant_cc_symbols`]).
    pub riscv_variant_cc: Vec<SymbolId>,
    /// PowerPC64: the merged `.gnu.attributes`
    /// ([`Arch::one_gnu_attributes`]).
    pub gnu_attributes: Option<super::arch::ppc64_attributes::Output>,
    /// PowerPC64: the TOC groups of a link that needs several TOC
    /// pointers.
    pub toc: super::arch::ppc64_toc::TocGroups,
    /// PowerPC64: the shape of PLT call stubs.
    pub ppc64_plt: crate::args::Ppc64PltOptions,
    /// 32-bit Arm: the merged `.ARM.attributes` and the exception index,
    /// which take the place of their first input section.
    pub arm: Option<Box<super::arch::arm::Prepared>>,
}

/// The string the linker adds to `.comment`.
#[must_use]
pub fn comment() -> Vec<u8> {
    let mut text = format!("Linker: {}", crate::version_line()).into_bytes();
    text.push(0);
    text
}

/// The default program interpreter on x86-64 Linux.
pub const DEFAULT_INTERPRETER: &str = "/lib64/ld-linux-x86-64.so.2";

fn u64_len(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

impl Synth {
    /// Apply the binding policy only when emitting the final image. It
    /// must not affect which definition wins or override localization.
    pub(crate) fn output_binding(&self, binding: u8) -> u8 {
        use crate::elf::read::consts::{STB_GLOBAL, STB_GNU_UNIQUE};
        if self.no_gnu_unique && binding == STB_GNU_UNIQUE {
            STB_GLOBAL
        } else {
            binding
        }
    }

    /// Whether the output is dynamic.
    #[must_use]
    pub fn dynamic(&self) -> bool {
        self.mode.is_some_and(|m| m.dynamic)
    }

    /// The shape of PLT entries: landing pads for x86-64 IBT or AArch64
    /// BTI, and AArch64 pointer authentication. An AArch64 shared object's
    /// entries need no landing pad, only the header does (GNU ld).
    #[must_use]
    pub fn plt_flags(&self) -> PltFlags {
        let executable = self.mode.is_none_or(|m| m.executable());
        PltFlags {
            landing_pad: self.ibt,
            entry_landing_pad: self.ibt
                && (matches!(self.arch, Arch::X86_64 | Arch::X32) || executable),
            authenticate: self.pac_plt && self.arch == Arch::AArch64,
            pic: self.mode.is_some_and(|m| m.pic),
            pc_relative: !self.toc.is_empty(),
            ppc64: self.ppc64_plt,
            keeps_toc: false,
            m68k: self.m68k_plt,
            long: self.long_plt,
        }
    }

    /// Plans GOT, PLT and copy relocation entries from the scan.
    pub fn plan_entries<F: crate::elf::read::ElfFormat>(
        &mut self,
        refs: &Refs<'_, '_, F>,
        scan: &ScanResult,
        mode: Mode,
    ) {
        let symbols = refs.symbols;
        self.arch = Arch::of_files(refs.files).unwrap_or(self.arch);
        self.mode = Some(mode);
        let locals = |pick: fn(&super::scan::FileScan) -> &Vec<u32>| -> Vec<(u32, u32)> {
            scan.files
                .iter()
                .enumerate()
                .flat_map(|(file, result)| {
                    let file = u32::try_from(file).unwrap_or(u32::MAX);
                    pick(result).iter().map(move |&symbol| (file, symbol))
                })
                .collect()
        };
        let dynamic = mode.dynamic;
        let uses_plt_got = self.arch.uses_plt_got();
        // A preemptible function with both a GOT entry and calls goes
        // through `.plt.got`, unless its PLT entry is its canonical address.
        let plt_got = move |f: SymbolFlags| {
            dynamic
                && uses_plt_got
                && f.contains(SymbolFlags::NEEDS_PLT | SymbolFlags::NEEDS_GOT)
                && !f.contains(SymbolFlags::NEEDS_CANONICAL_PLT)
        };
        let global_entries = self.arch.global_entry_size() != 0;
        // One pass over the symbol flags for all the lists: they are
        // sparse (clang: 1.5 million symbols, a few thousand entries), and
        // a symbol with none of the flags costs one test.
        let flagged = Self::flagged_lists(symbols, &|f| {
            [
                f.contains(SymbolFlags::NEEDS_GOT),
                f.contains(SymbolFlags::NEEDS_TLSGD),
                f.contains(SymbolFlags::NEEDS_GOTTPOFF),
                f.contains(SymbolFlags::NEEDS_TLSDESC),
                f.contains(NEEDS_IPLT),
                dynamic
                    && f.contains(SymbolFlags::NEEDS_PLT)
                    && f.intersects(PREEMPTIBLE | super::reloc::UNBOUND_PLT)
                    && !f.contains(NEEDS_IPLT)
                    && !plt_got(f),
                plt_got(f) && !f.contains(NEEDS_IPLT),
                f.contains(SymbolFlags::NEEDS_COPY_RELOC),
                f.contains(super::scan::NEEDS_GOTDTPOFF),
                global_entries
                    && (f.contains(SymbolFlags::NEEDS_CANONICAL_PLT)
                        || f.contains(NEEDS_IPLT | SymbolFlags::ADDRESS_TAKEN)),
            ]
        });
        let [
            got,
            tlsgd,
            gottpoff,
            tlsdesc,
            iplt,
            plt,
            plt_got_list,
            copies,
            gotdtpoff,
            global_entry_list,
        ] = flagged;
        self.got = EntryList::new(got, locals(|f| &f.got_locals));
        self.tlsgd = EntryList::new(tlsgd, locals(|f| &f.tlsgd_locals));
        self.gottpoff = EntryList::new(gottpoff, locals(|f| &f.gottpoff_locals));
        self.tlsdesc = EntryList::new(tlsdesc, locals(|f| &f.tlsdesc_locals));
        self.gotdtpoff = EntryList::new(gotdtpoff, locals(|f| &f.gotdtpoff_locals));
        self.tlsld = scan.tls_ld();
        self.iplt = EntryList::new(iplt, locals(|f| &f.iplt_locals));
        self.plt = EntryList::new(plt, Vec::new());
        // The scan does not tell which local IFUNCs only calls refer to.
        self.global_entries = EntryList::new(
            global_entry_list,
            if global_entries {
                self.iplt.locals.clone()
            } else {
                Vec::new()
            },
        );
        self.plt_got = EntryList::new(plt_got_list, Vec::new());
        self.plan_copies(refs, copies);
        let has_got_plt = !self.got.is_empty()
            || !self.plt.is_empty()
            || !self.iplt.is_empty()
            || !self.plt_got.is_empty()
            || !self.tlsgd.is_empty()
            || !self.gottpoff.is_empty()
            || !self.tlsdesc.is_empty()
            || !self.gotdtpoff.is_empty()
            || self.tlsld
            || scan.uses_got_base();
        // A static executable has no dynamic linker to use the reserved
        // `.got.plt` words; GNU ld's i386, Arm, AArch64, s390x and m68k backends still
        // reserve them. AArch64 has a separate header at the start of .got.
        let reserve = (dynamic
            || self.arch.is_arm()
            || matches!(
                self.arch,
                Arch::I386 | Arch::AArch64 | Arch::S390x | Arch::M68k
            ))
            && has_got_plt;
        self.got_plt_reserved = if reserve {
            self.arch.got_plt_reserved()
        } else {
            0
        };
        self.got_header = self.arch.got_header_words();
        if self.arch == Arch::AArch64 && has_got_plt {
            self.got_header = 1;
        }
        // s390x keeps the GOT pointer at the very start of the GOT area,
        // so the reserved words belong to whichever of `.got` and
        // `.got.plt` comes first (GNU ld's `s390_gotplt_after_got_p`).
        if self.arch == Arch::S390x && !self.bind_now {
            self.got_header = self.got_plt_reserved;
            self.got_plt_reserved = 0;
        }
        if self.arch.is_riscv() {
            self.riscv_attributes = super::arch::riscv::attributes::collect(refs);
            if dynamic {
                self.riscv_variant_cc = super::arch::riscv::variant_cc_symbols(refs);
            }
        }
        if self.arch.one_gnu_attributes() {
            self.gnu_attributes = super::arch::ppc64_attributes::collect(refs);
        }
        if self.arch == Arch::M68k {
            self.m68k_got = Some(Box::new(super::arch::m68k_got::Plan::new(
                scan.files.iter().map(|file| file.m68k_got.as_slice()),
                self.got_type,
                self.bind_now,
            )));
        }
        self.section_dyn_relocs = scan.section_dyn_relocs();
        self.section_packable = scan.section_packable();
        self.got_dyn_relocs = self.count_got_relocs(refs);
    }

    /// Splits a PowerPC64 link's objects into TOC groups when one TOC
    /// pointer does not serve them all ([`super::arch::ppc64_toc`]). Runs
    /// after [`Synth::plan_entries`], once the GOT entries are known.
    pub fn plan_toc<F: crate::elf::read::ElfFormat>(
        &mut self,
        refs: &Refs<'_, '_, F>,
        context: &super::reloc::Context,
        placement: &super::place::Placement<'_>,
    ) {
        let toc = super::arch::ppc64_toc::plan(refs, context, placement, self);
        if !toc.is_empty() {
            self.toc = toc;
            self.got_dyn_relocs = self.count_got_relocs(refs);
        }
    }

    /// The symbols each of `tests`' predicates holds for, in symbol ID
    /// order, from one parallel pass over the flags. A chunk builds its own
    /// lists, and the chunks are joined in order, so the result does not
    /// depend on scheduling.
    fn flagged_lists<const N: usize>(
        symbols: &crate::symbols::SymbolTable<'_>,
        tests: &(dyn Fn(SymbolFlags) -> [bool; N] + Sync),
    ) -> [Vec<SymbolId>; N] {
        /// Symbols per task.
        const CHUNK: usize = 16 << 10;
        let count = symbols.len();
        let parts: Vec<[Vec<SymbolId>; N]> = (0..count.div_ceil(CHUNK))
            .into_par_iter()
            .map(|chunk| {
                let lo = chunk.saturating_mul(CHUNK);
                let hi = lo.saturating_add(CHUNK).min(count);
                let mut lists: [Vec<SymbolId>; N] = std::array::from_fn(|_| Vec::new());
                for index in lo..hi {
                    let id = SymbolId::new(index);
                    for (list, hit) in lists.iter_mut().zip(tests(symbols.flags(id))) {
                        if hit {
                            list.push(id);
                        }
                    }
                }
                lists
            })
            .collect();
        let mut lists: [Vec<SymbolId>; N] = std::array::from_fn(|_| Vec::new());
        for part in parts {
            for (list, mut chunk) in lists.iter_mut().zip(part) {
                list.append(&mut chunk);
            }
        }
        lists
    }

    /// Allocates space for copy relocations, in symbol order.
    ///
    /// Symbols that share a definition (the same section and value in the
    /// same shared library, such as glibc's `environ` and `__environ`) share
    /// one copy: every alias the library defines becomes an alias of the
    /// copy and is exported, so the library binds all of them to it, as lld
    /// does.
    fn plan_copies<F: crate::elf::read::ElfFormat>(
        &mut self,
        refs: &Refs<'_, '_, F>,
        symbols: Vec<SymbolId>,
    ) {
        // (file, shndx, value) of each symbol's definition.
        let key = |id: SymbolId| -> Option<(usize, u16, u64)> {
            let def = refs.symbols.definition(id);
            let shared = refs.files.get(def.file.index())?.shared.as_ref()?;
            let index = *shared.symbols.get(def.index as usize)?;
            let raw = shared.elf.symbols().get_raw(index as usize)?;
            Some((def.file.index(), raw.st_shndx, raw.st_value))
        };
        let mut bss = (0u64, 1u64);
        let mut relro = (0u64, 1u64);
        let mut copies: Vec<CopyReloc> = Vec::with_capacity(symbols.len());
        // Index the canonical copy by address. Allocation order comes from
        // the symbol IDs, never from the order of the hash table.
        let mut keys = hashbrown::HashMap::with_capacity_and_hasher(
            symbols.len(),
            foldhash::fast::FixedState::with_seed(0x636f_7079),
        );
        let mut files = Vec::new();
        let mut aliases: Vec<(SymbolId, usize)> = Vec::new();
        for id in symbols {
            if let Some(address) = key(id) {
                match keys.entry(address) {
                    hashbrown::hash_map::Entry::Occupied(entry) => {
                        aliases.push((id, *entry.get()));
                        continue;
                    }
                    hashbrown::hash_map::Entry::Vacant(entry) => {
                        entry.insert(copies.len());
                        if files.last() != Some(&address.0) {
                            files.push(address.0);
                        }
                    }
                }
            }
            let (size, align, read_only) = copy_shape(refs, id);
            let block = if read_only { &mut relro } else { &mut bss };
            let mask = align.wrapping_sub(1);
            let offset = block.0.checked_add(mask).map_or(block.0, |v| v & !mask);
            block.0 = offset.saturating_add(size);
            block.1 = block.1.max(align);
            copies.push(CopyReloc {
                symbol: id,
                offset,
                size,
                relro: read_only,
            });
        }
        // Other symbols the libraries define at the copied addresses.
        files.sort_unstable();
        files.dedup();
        for file in files {
            let Some(shared) = refs.files.get(file).and_then(|f| f.shared.as_ref()) else {
                continue;
            };
            let ids = refs.resolution.symbol_ids(crate::ids::FileId::new(file));
            for (local, (&index, &id)) in shared.symbols.iter().zip(ids).enumerate() {
                // The versioned names of the same definitions add nothing.
                if !matches!(
                    shared.uses.get(local),
                    Some(crate::symbols::SymbolUse::Definition { .. })
                ) || refs.symbols.name(id).version().is_some()
                {
                    continue;
                }
                let Some(raw) = shared.elf.symbols().get_raw(index as usize) else {
                    continue;
                };
                let Some(&copy) = keys.get(&(file, raw.st_shndx, raw.st_value)) else {
                    continue;
                };
                let def = refs.symbols.definition(id);
                if def.file.index() == file && copies.get(copy).is_some_and(|c| c.symbol != id) {
                    aliases.push((id, copy));
                }
            }
        }
        aliases.sort_unstable();
        aliases.dedup_by_key(|(id, _)| *id);
        self.copies = copies;
        self.copy_aliases = aliases;
        self.dynbss = bss;
        self.dynrelro = relro;
    }

    /// The copy relocation `id` has or shares, if any.
    #[must_use]
    pub fn copy_of(&self, id: SymbolId) -> Option<&CopyReloc> {
        if let Ok(at) = self.copies.binary_search_by_key(&id, |c| c.symbol) {
            return self.copies.get(at);
        }
        let at = self
            .copy_aliases
            .binary_search_by_key(&id, |(alias, _)| *alias)
            .ok()?;
        let &(_, copy) = self.copy_aliases.get(at)?;
        self.copies.get(copy)
    }

    /// Counts the `.rela.dyn` relocations of GOT entries and copies:
    /// `(relative, other)`.
    fn count_got_relocs<F: crate::elf::read::ElfFormat>(
        &self,
        refs: &Refs<'_, '_, F>,
    ) -> (u64, u64) {
        let Some(mode) = self.mode.filter(|m| m.dynamic) else {
            return (0, 0);
        };
        let mut relative = 0u64;
        let mut other = 0u64;
        let mut add = |reloc: SlotReloc| match reloc {
            SlotReloc::None => {}
            SlotReloc::Relative => relative = relative.saturating_add(1),
            SlotReloc::Symbolic(_) | SlotReloc::Module(_) => other = other.saturating_add(1),
        };
        self.for_each_got_entry(&mut |_, owner, kind| {
            // The module-local pair: only a shared object does not know
            // its module ID (an executable is module 1), and the pair's
            // second word is zero.
            let [first, second] = got_slot_relocs(refs, mode, owner, kind);
            add(first);
            if kind != GotKind::TlsLd {
                add(second);
            }
        });
        // The copies a PowerPC64 TOC group has of its own.
        for (_, group) in self.toc.iter() {
            for (kind, owner, _) in group.entries() {
                let [first, second] = got_slot_relocs(refs, mode, owner, kind);
                add(first);
                add(second);
            }
        }
        other = other.saturating_add(u64_len(self.copies.len()));
        // IFUNC slots whose IRELATIVE relocations go to `.rela.dyn`.
        if !self.arch.irelative_in_rela_plt() {
            other = other.saturating_add(u64_len(self.iplt.len()));
        }
        (relative, other)
    }

    /// Calls `visit` with the GOT word, owner and kind of every GOT entry.
    /// The module-local pair's owner is no symbol: local symbol 0 of
    /// file 0.
    pub fn for_each_got_entry(&self, visit: &mut dyn FnMut(u64, Owner, GotKind)) {
        if let Some(plan) = &self.m68k_got {
            for (word, owner, kind) in plan.iter() {
                visit(word, owner, kind);
            }
            return;
        }
        for (list, kind, width) in [
            (&self.got, GotKind::Address, 1u64),
            (&self.tlsgd, GotKind::TlsGd, 2),
            (&self.gottpoff, GotKind::TpOff, 1),
            (&self.tlsdesc, GotKind::TlsDesc, 2),
            (&self.gotdtpoff, GotKind::DtpOff, 1),
        ] {
            let mut word = self.got_base_word(kind);
            for owner in list.iter() {
                visit(word, owner, kind);
                word = word.saturating_add(width);
            }
        }
        if self.tlsld {
            visit(
                self.got_base_word(GotKind::TlsLd),
                Owner::Local { file: 0, symbol: 0 },
                GotKind::TlsLd,
            );
        }
    }

    /// Number of `.rela.dyn` entries.
    #[must_use]
    pub fn rela_dyn_count(&self) -> u64 {
        self.got_dyn_relocs
            .0
            .saturating_add(self.got_dyn_relocs.1)
            .saturating_add(self.section_dyn_relocs.0)
            .saturating_add(self.section_dyn_relocs.1)
            .saturating_sub(self.relr_count())
    }

    /// Number of `R_X86_64_RELATIVE` relocations in `.rela.dyn`.
    #[must_use]
    pub fn relative_count(&self) -> u64 {
        self.got_dyn_relocs
            .0
            .saturating_add(self.section_dyn_relocs.0)
            .saturating_sub(self.relr_count())
    }

    /// Number of relative relocations packed into `.relr.dyn`: the GOT's
    /// (whose entries are all word-aligned) and the packable ones of input
    /// sections, when `-z pack-relative-relocs` applies.
    #[must_use]
    pub fn relr_count(&self) -> u64 {
        if self.relr {
            self.got_dyn_relocs.0.saturating_add(self.section_packable)
        } else {
            0
        }
    }

    /// Number of words the GOT occupies.
    #[must_use]
    pub fn got_words(&self) -> u64 {
        if let Some(plan) = &self.m68k_got {
            return self.got_header.saturating_add(plan.words());
        }
        self.got_header
            .saturating_add(u64_len(self.got.len()))
            .saturating_add(u64_len(self.tlsgd.len()).saturating_mul(2))
            .saturating_add(u64_len(self.gottpoff.len()))
            .saturating_add(u64_len(self.tlsdesc.len()).saturating_mul(2))
            .saturating_add(if self.tlsld { 2 } else { 0 })
            .saturating_add(u64_len(self.gotdtpoff.len()))
    }

    /// The first GOT word of each kind of entry.
    #[must_use]
    pub fn got_base_word(&self, kind: GotKind) -> u64 {
        let header = self.got_header;
        let address = header.saturating_add(u64_len(self.got.len()));
        let tlsgd = address.saturating_add(u64_len(self.tlsgd.len()).saturating_mul(2));
        let tpoff = tlsgd.saturating_add(u64_len(self.gottpoff.len()));
        let desc = tpoff.saturating_add(u64_len(self.tlsdesc.len()).saturating_mul(2));
        let ld = desc.saturating_add(if self.tlsld { 2 } else { 0 });
        match kind {
            GotKind::Address => header,
            GotKind::TlsGd => address,
            GotKind::TpOff => tlsgd,
            GotKind::TlsDesc => tpoff,
            GotKind::TlsLd => desc,
            GotKind::DtpOff => ld,
        }
    }

    /// The GOT word of `owner`'s entry of `kind`.
    #[must_use]
    pub fn got_word(&self, owner: Owner, kind: GotKind) -> Option<u64> {
        if let Some(plan) = &self.m68k_got {
            return plan.word(None, owner, kind);
        }
        let (list, width) = match kind {
            GotKind::Address => (&self.got, 1u64),
            GotKind::TlsGd => (&self.tlsgd, 2),
            GotKind::TpOff => (&self.gottpoff, 1),
            GotKind::TlsDesc => (&self.tlsdesc, 2),
            GotKind::DtpOff => (&self.gotdtpoff, 1),
            GotKind::TlsLd => return self.tlsld.then(|| self.got_base_word(GotKind::TlsLd)),
        };
        let index = u64::try_from(list.index(owner)?).ok()?;
        self.got_base_word(kind)
            .checked_add(index.checked_mul(width)?)
    }

    /// Number of PLT entries in `.plt` (and `.plt.sec`) of a dynamic output:
    /// preemptible functions, then IFUNCs.
    #[must_use]
    pub fn plt_entries(&self) -> u64 {
        u64_len(self.plt.len()).saturating_add(u64_len(self.iplt.len()))
    }

    /// The offset, in the part that holds the call stubs (`.plt.sec`, or
    /// `.plt` in a static executable), of the global entry stubs after them.
    #[must_use]
    pub fn global_entries_offset(&self) -> u64 {
        let flags = self.plt_flags();
        if self.dynamic() {
            self.plt_entries()
                .saturating_mul(self.arch.plt_sec_entry_size(flags))
        } else {
            u64_len(self.iplt.len()).saturating_mul(self.arch.iplt_entry_size(flags))
        }
    }

    /// The bytes the global entry stubs take.
    fn global_entries_size(&self) -> u64 {
        u64_len(self.global_entries.len()).saturating_mul(self.arch.global_entry_size())
    }

    /// The PLT index (in `.plt` entries and `.got.plt` slots) of `owner`.
    #[must_use]
    pub fn plt_index(&self, owner: Owner) -> Option<u64> {
        if let Some(index) = self.plt.index(owner) {
            return u64::try_from(index).ok();
        }
        let index = u64::try_from(self.iplt.index(owner)?).ok()?;
        if self.dynamic() {
            index.checked_add(u64_len(self.plt.len()))
        } else {
            Some(index)
        }
    }

    /// Size and alignment of a synthetic part.
    #[must_use]
    pub fn size_align(&self, kind: Synthetic) -> (u64, u64) {
        let count = |list: &EntryList| u64_len(list.len());
        let dynamic = self.dynamic();
        let word = self.arch.kind();
        match kind {
            Synthetic::None => (0, 1),
            Synthetic::AndroidMemtag => (
                self.memtag
                    .map_or(0, |_| super::arch::aarch64::Memtag::NOTE_SIZE),
                4,
            ),
            Synthetic::BuildId => match self.build_id {
                Some(size) => (16u64.saturating_add(align4(size)), 4),
                None => (0, 1),
            },
            Synthetic::Interp => (self.interp.as_ref().map_or(0, |i| u64_len(i.len())), 1),
            Synthetic::Hash
            | Synthetic::GnuHash
            | Synthetic::DynSym
            | Synthetic::DynStr
            | Synthetic::VerSym
            | Synthetic::VerDef
            | Synthetic::VerNeed
            | Synthetic::Dynamic => self
                .dynamic_sizes
                .iter()
                .find(|(k, ..)| *k == kind)
                .map_or((0, 1), |&(_, size, align)| (size, align)),
            Synthetic::RelaDyn => (
                self.rela_dyn_count()
                    .saturating_mul(self.arch.dyn_reloc_size()),
                word.word_size(),
            ),
            Synthetic::RelrDyn => {
                if self.relr_count() > 0 {
                    (self.relr_size, word.word_size())
                } else {
                    (0, word.word_size())
                }
            }
            Synthetic::RelaPlt => {
                let entries = if dynamic && !self.arch.irelative_in_rela_plt() {
                    u64_len(self.plt.len())
                } else if dynamic {
                    self.plt_entries()
                } else {
                    count(&self.iplt)
                };
                (
                    entries.saturating_mul(self.arch.dyn_reloc_size()),
                    word.word_size(),
                )
            }
            Synthetic::Plt => {
                let flags = self.plt_flags();
                let align = self.arch.plt_align();
                if dynamic {
                    // GNU ld keeps the lazy PLT header when only `.plt.got`
                    // entries exist.
                    let entries = self.plt_entries();
                    if entries == 0 && self.plt_got.is_empty() {
                        (0, align)
                    } else {
                        (
                            self.arch
                                .plt_header_size(flags)
                                .saturating_add(self.arch.plt_entries_size(entries, flags)),
                            align,
                        )
                    }
                } else {
                    (
                        self.global_entries_offset()
                            .saturating_add(self.global_entries_size()),
                        self.arch.stub_align(self.arch.iplt_align(), flags),
                    )
                }
            }
            Synthetic::PltSec => {
                // x86-64 IBT splits the PLT in two, and PowerPC64 calls
                // through stubs there.
                if dynamic && self.arch.has_plt_sec(self.ibt) {
                    (
                        self.global_entries_offset()
                            .saturating_add(self.global_entries_size()),
                        self.arch
                            .stub_align(self.arch.plt_align(), self.plt_flags()),
                    )
                } else {
                    (0, self.arch.plt_align())
                }
            }
            Synthetic::PltGot => {
                let entry = self.arch.plt_got_entry_size(self.plt_flags());
                let align = if entry >= 16 { 16 } else { 8 };
                (count(&self.plt_got).saturating_mul(entry), align)
            }
            Synthetic::EhFrameHdr => {
                if self.eh_frame_hdr {
                    (12u64.saturating_add(self.fde_count.saturating_mul(8)), 4)
                } else {
                    (0, 1)
                }
            }
            Synthetic::EhFrameEnd => (if self.eh_frame_end { 4 } else { 0 }, 4),
            Synthetic::Aarch64Attributes => (
                self.aarch64_attributes
                    .as_ref()
                    .map_or(0, |data| data.len() as u64),
                1,
            ),
            Synthetic::GnuProperty => (
                self.property_note
                    .as_ref()
                    .map_or(0, |n| u64::try_from(n.len()).unwrap_or(0)),
                word.word_size(),
            ),
            Synthetic::Got => (
                self.got_words().saturating_mul(self.arch.got_entry_size()),
                self.arch.got_entry_size(),
            ),
            Synthetic::GotPlt => {
                let slots = if dynamic {
                    self.plt_entries()
                } else {
                    count(&self.iplt)
                };
                (
                    slots
                        .saturating_mul(self.arch.got_plt_slot_words())
                        .saturating_add(self.got_plt_reserved)
                        .saturating_mul(self.arch.got_entry_size()),
                    self.arch.got_entry_size(),
                )
            }
            Synthetic::DynBss => self.dynbss,
            Synthetic::DynRelro => self.dynrelro,
            Synthetic::Common => self.common,
            Synthetic::TlsCommon => self.tls_common,
            Synthetic::Comment => (u64::try_from(comment().len()).unwrap_or(0), 1),
        }
    }
}

/// Size, alignment and read-only-ness of the space a copy relocation of
/// `id` needs, from the shared library's definition.
fn copy_shape<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    id: SymbolId,
) -> (u64, u64, bool) {
    use crate::elf::read::consts::SHF_WRITE;
    let def = refs.symbols.definition(id);
    let Some(shared) = refs
        .files
        .get(def.file.index())
        .and_then(|f| f.shared.as_ref())
    else {
        return (0, 1, false);
    };
    let Some(raw) = shared
        .symbols
        .get(def.index as usize)
        .and_then(|&index| shared.elf.symbols().get_raw(index as usize))
    else {
        return (0, 1, false);
    };
    let section = shared
        .elf
        .elf()
        .section_header(u32::from(raw.st_shndx))
        .ok();
    let section_align = section.map_or(1, |s| s.sh_addralign.max(1));
    let value_align = if raw.st_value == 0 {
        u64::MAX
    } else {
        1u64.checked_shl(raw.st_value.trailing_zeros())
            .unwrap_or(u64::MAX)
    };
    let align = section_align.min(value_align).clamp(1, 1 << 20);
    let align = if align.is_power_of_two() { align } else { 1 };
    // A copy of data in a read-only (RELRO) part of the library belongs in
    // the executable's RELRO region too.
    let read_only = section.is_some_and(|s| s.sh_flags & SHF_WRITE == 0);
    (raw.st_size, align, read_only)
}

/// Whether the output's `EI_OSABI` is `ELFOSABI_GNU`.
///
/// GNU ld sets it for an output that carries a GNU symbol-table or section
/// extension: an `STT_GNU_IFUNC` symbol, an `STB_GNU_UNIQUE` binding, or a
/// `SHF_GNU_RETAIN` or `SHF_GNU_MBIND` section. Assemblers stamp exactly
/// those objects `ELFOSABI_GNU` themselves, so qld reads the flag off the
/// relocatable inputs rather than re-deriving it, and adds the case an
/// input cannot show: an IFUNC stub the link synthesized. Shared libraries
/// do not count — a dynamic executable of a GNU libc stays `ELFOSABI_NONE`
/// in GNU ld too.
#[must_use]
pub fn gnu_osabi<F: crate::elf::read::ElfFormat>(files: &[ElfInput<'_, F>], synth: &Synth) -> bool {
    !synth.iplt.is_empty()
        || files.iter().any(|file| {
            file.object.as_ref().is_some_and(|object| {
                object.elf.elf().header().os_abi == crate::elf::read::consts::ELFOSABI_GNU
            })
        })
}

/// The dynamic relocation one GOT word needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotReloc {
    /// None: the word is final at link time.
    None,
    /// A relative relocation.
    Relative,
    /// A relocation of this kind against the owner's dynamic symbol.
    Symbolic(DynKind),
    /// A relocation of this kind against symbol 0 (the output itself).
    Module(DynKind),
}

/// The dynamic relocations of the (one or two) GOT words of `owner`'s
/// entry of `kind`.
#[must_use]
pub fn got_slot_relocs<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    mode: Mode,
    owner: Owner,
    kind: GotKind,
) -> [SlotReloc; 2] {
    if !mode.dynamic {
        return [SlotReloc::None; 2];
    }
    if kind == GotKind::TlsLd {
        // In an executable the module ID is known (1), so the pair is a
        // link-time constant; only a shared object needs the relocation.
        if !mode.shared {
            return [SlotReloc::None; 2];
        }
        return [SlotReloc::Module(DynKind::DtpMod), SlotReloc::None];
    }
    let target = match owner {
        Owner::Global(id) => Some(refs.global_target(id, true)),
        Owner::Local { file, symbol } => refs.target(file as usize, symbol as usize),
    };
    let Some(target) = target else {
        return [SlotReloc::None; 2];
    };
    let flags = target
        .global
        .map_or(SymbolFlags::EMPTY, |id| refs.symbols.flags(id));
    let preemptible = target.global.is_some() && flags.contains(PREEMPTIBLE);
    let defined = !matches!(target.def, Def::Undefined { .. } | Def::Shared(_));
    let absolute =
        matches!(target.def, Def::Absolute(_)) || flags.contains(super::defined::ABSOLUTE);
    match kind {
        GotKind::Address => {
            if preemptible {
                [SlotReloc::Symbolic(DynKind::GlobDat), SlotReloc::None]
            } else if mode.pic && defined && !absolute {
                [SlotReloc::Relative, SlotReloc::None]
            } else {
                [SlotReloc::None; 2]
            }
        }
        GotKind::TpOff => {
            if preemptible {
                [SlotReloc::Symbolic(DynKind::TpOff), SlotReloc::None]
            } else if mode.shared {
                [SlotReloc::Module(DynKind::TpOff), SlotReloc::None]
            } else {
                [SlotReloc::None; 2]
            }
        }
        GotKind::TlsGd => {
            if preemptible {
                [
                    SlotReloc::Symbolic(DynKind::DtpMod),
                    SlotReloc::Symbolic(DynKind::DtpOff),
                ]
            } else if mode.shared {
                [SlotReloc::Module(DynKind::DtpMod), SlotReloc::None]
            } else {
                [SlotReloc::None; 2]
            }
        }
        GotKind::TlsDesc => {
            if preemptible {
                [SlotReloc::Symbolic(DynKind::TlsDesc), SlotReloc::None]
            } else {
                [SlotReloc::Module(DynKind::TlsDesc), SlotReloc::None]
            }
        }
        GotKind::TlsLd => [SlotReloc::Module(DynKind::DtpMod), SlotReloc::None],
        // The offset is known at link time unless the variable is
        // preemptible (lld writes it even then).
        GotKind::DtpOff => {
            if preemptible {
                [SlotReloc::Symbolic(DynKind::DtpOff), SlotReloc::None]
            } else {
                [SlotReloc::None; 2]
            }
        }
    }
}

fn align4(value: u64) -> u64 {
    value.saturating_add(3) & !3
}

/// Plans `.note.gnu.build-id`.
#[must_use]
pub fn plan_build_id(options: &LinkOptions) -> Option<u64> {
    if options.build_id == BuildId::None {
        return None;
    }
    build_id_size(&options.build_id).and_then(|s| u64::try_from(s).ok())
}

/// Whether `file` is the note qld made for `--package-metadata`, which says
/// nothing about the program's properties.
pub(super) fn is_package_note<F: crate::elf::read::ElfFormat>(file: &ElfInput<'_, F>) -> bool {
    let name = super::binary_input::PACKAGE_NOTE;
    // Asked for every file: no copy, and no path comparison by component.
    file.file.is_some_and(|f| f.path().as_os_str() == name)
}

/// Reports the x86 inputs without the IBT or SHSTK property, as
/// `-z cet-report=` asks. `-z ibt` and `-z shstk` mark the output whatever
/// the inputs say, and turn off their half. Returns the number of errors.
pub fn report_cet<F: crate::elf::read::ElfFormat>(
    files: &[ElfInput<'_, F>],
    resolution: &crate::symbols::Resolution<'_>,
    options: &LinkOptions,
    arch: Arch,
    diagnostics: &dyn DiagnosticSink,
) -> usize {
    use crate::args::ReportLevel;
    let level = options.x86.cet_report;
    if (level == ReportLevel::None && !options.x86.force_ibt)
        || !matches!(arch, Arch::I386 | Arch::X32 | Arch::X86_64)
    {
        return 0;
    }
    let mut errors = 0usize;
    for (index, file) in files.iter().enumerate() {
        let Some(object) = &file.object else {
            continue;
        };
        if is_package_note(file) || !resolution.is_live(crate::ids::FileId::new(index)) {
            continue;
        }
        let features = object
            .properties
            .and_then(|p| p.x86_feature_1_and)
            .unwrap_or(0);
        let ibt = !options.x86.ibt && features & GNU_PROPERTY_X86_FEATURE_1_IBT == 0;
        // lld's force-ibt warns by default. An explicit CET report
        // already diagnoses missing properties at its chosen severity.
        if level == ReportLevel::None {
            if ibt {
                diagnostics.emit(Diagnostic::warning(format!(
                    "{}: -z force-ibt: file does not have GNU_PROPERTY_X86_FEATURE_1_IBT property",
                    file.display()
                )));
            }
            continue;
        }
        let shstk = !options.x86.shstk && features & GNU_PROPERTY_X86_FEATURE_1_SHSTK == 0;
        let missing = match (ibt, shstk) {
            (true, true) => "IBT and SHSTK properties",
            (true, false) => "IBT property",
            (false, true) => "SHSTK property",
            (false, false) => continue,
        };
        let message = format!("{}: missing {missing}", file.display());
        diagnostics.emit(if level == ReportLevel::Error {
            errors = errors.saturating_add(1);
            Diagnostic::error(message)
        } else {
            Diagnostic::warning(message)
        });
    }
    errors
}

/// The architecture feature bits every regular object has (0 without
/// objects): x86 `FEATURE_1_AND` or AArch64 `FEATURE_1_AND`, whichever the
/// link targets.
#[must_use]
pub fn input_features<F: crate::elf::read::ElfFormat>(files: &[ElfInput<'_, F>]) -> u32 {
    let arch = Arch::of_files(files);
    let mut feature_and: Option<u32> = None;
    for file in files {
        let Some(object) = &file.object else {
            continue;
        };
        if is_package_note(file) {
            continue;
        }
        let properties = object.properties.unwrap_or_default();
        let features = match arch {
            Some(Arch::AArch64) => properties.aarch64_feature_1_and,
            Some(Arch::RiscV64 | Arch::RiscV32) => properties.riscv_feature_1_and,
            _ => properties.x86_feature_1_and,
        }
        .unwrap_or(0);
        feature_and = Some(feature_and.map_or(features, |f| f & features));
    }
    feature_and.unwrap_or(0)
}

/// The features a RISC-V output is marked with: those every input is, as
/// changed by `-z zicfilp=` and `-z zicfiss=`.
fn riscv_features<F: crate::elf::read::ElfFormat>(
    files: &[ElfInput<'_, F>],
    options: &LinkOptions,
) -> u32 {
    use crate::elf::read::consts::{
        GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG as FUNC_SIG,
        GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED as UNLABELED,
        GNU_PROPERTY_RISCV_FEATURE_1_CFI_SS as SHADOW_STACK,
    };
    let features = input_features(files);
    let features = match options.riscv.zicfilp {
        LandingPads::Unlabeled => (features & !FUNC_SIG) | UNLABELED,
        LandingPads::FuncSig => (features & !UNLABELED) | FUNC_SIG,
        LandingPads::Never => features & !(UNLABELED | FUNC_SIG),
        LandingPads::Implicit => features,
    };
    mark(features, SHADOW_STACK, options.riscv.zicfiss)
}

/// `features` with `bit` as `-z gcs=` or `-z zicfiss=` ask for it.
fn mark(features: u32, bit: u32, wanted: FeatureMark) -> u32 {
    match wanted {
        FeatureMark::Implicit => features,
        FeatureMark::Never => features & !bit,
        FeatureMark::Always => features | bit,
    }
}

/// Output feature bits shared by the GNU property and Arm build attributes.
pub(super) fn aarch64_features(mut features: u32, options: &LinkOptions) -> u32 {
    if options.aarch64.force_bti {
        features |= GNU_PROPERTY_AARCH64_FEATURE_1_BTI;
    }
    mark(
        features,
        GNU_PROPERTY_AARCH64_FEATURE_1_GCS,
        options.aarch64.gcs,
    )
}

/// Whether PLT entries carry a landing pad: x86-64 IBT (`-z ibtplt`,
/// `-z ibt`, or every object marked), AArch64 BTI (every object marked,
/// or `-z force-bti`) or RISC-V Zicfilp without labels (the output is so
/// marked).
#[must_use]
pub fn plan_ibt<F: crate::elf::read::ElfFormat>(
    files: &[ElfInput<'_, F>],
    options: &LinkOptions,
) -> bool {
    let arch = Arch::of_files(files);
    if arch == Some(Arch::AArch64) {
        return options.aarch64.force_bti
            || input_features(files) & GNU_PROPERTY_AARCH64_FEATURE_1_BTI != 0;
    }
    if matches!(arch, Some(Arch::RiscV64 | Arch::RiscV32)) {
        return riscv_features(files, options)
            & crate::elf::read::consts::GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED
            != 0;
    }
    if !matches!(arch, Some(Arch::I386 | Arch::X32 | Arch::X86_64)) {
        return false;
    }
    options.x86.ibtplt
        || options.x86.force_ibt
        || options.x86.ibt
        || input_features(files) & GNU_PROPERTY_X86_FEATURE_1_IBT != 0
}

/// Whether PLT entries authenticate the addresses they load: AArch64
/// `-z pac-plt`.
#[must_use]
pub fn plan_pac_plt<F: crate::elf::read::ElfFormat>(
    files: &[ElfInput<'_, F>],
    options: &LinkOptions,
) -> bool {
    options.aarch64.pac_plt && Arch::of_files(files) == Some(Arch::AArch64)
}

/// The warnings `-z force-bti` gives, as GNU ld does: one for each input
/// object without the BTI property.
#[must_use]
pub fn force_bti_warnings<F: crate::elf::read::ElfFormat>(
    files: &[ElfInput<'_, F>],
    options: &LinkOptions,
) -> Vec<Diagnostic> {
    if !options.aarch64.force_bti || Arch::of_files(files) != Some(Arch::AArch64) {
        return Vec::new();
    }
    files
        .iter()
        .filter(|file| {
            file.object.as_ref().is_some_and(|object| {
                let features = object
                    .properties
                    .unwrap_or_default()
                    .aarch64_feature_1_and
                    .unwrap_or(0);
                features & GNU_PROPERTY_AARCH64_FEATURE_1_BTI == 0
            })
        })
        .map(|file| {
            Diagnostic::warning(format!(
                "{}: BTI is required by -z force-bti, but this input object file lacks the necessary property note",
                file.display()
            ))
            .order(file.position.raw())
        })
        .collect()
}

/// The warnings about objects at odds with the features the command line
/// marks the output with, as lld gives them: `-z gcs=always` and objects
/// not marked with GCS (and shared libraries, which the program then needs
/// to be), or `-z zicfilp=` and objects marked with the other scheme.
#[must_use]
pub fn feature_warnings<F: crate::elf::read::ElfFormat>(
    files: &[ElfInput<'_, F>],
    options: &LinkOptions,
) -> Vec<Diagnostic> {
    use crate::elf::read::consts::{
        GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG as FUNC_SIG,
        GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED as UNLABELED,
    };
    let arch = Arch::of_files(files);
    let gcs = arch == Some(Arch::AArch64) && options.aarch64.gcs == FeatureMark::Always;
    let conflict = match (arch, options.riscv.zicfilp) {
        (Some(Arch::RiscV64 | Arch::RiscV32), LandingPads::Unlabeled) => {
            Some((FUNC_SIG, "unlabeled", "FUNC_SIG"))
        }
        (Some(Arch::RiscV64 | Arch::RiscV32), LandingPads::FuncSig) => {
            Some((UNLABELED, "func-sig", "UNLABELED"))
        }
        _ => None,
    };
    if !gcs && conflict.is_none() {
        return Vec::new();
    }
    let warning = |file: &ElfInput<'_, F>, text: String| {
        Diagnostic::warning(format!("{}: {text}", file.display())).order(file.position.raw())
    };
    let mut warnings = Vec::new();
    for file in files {
        if gcs
            && let Some(shared) = &file.shared
            && shared
                .elf
                .elf()
                .gnu_properties()
                .ok()
                .and_then(|properties| properties.aarch64_feature_1_and)
                .unwrap_or(0)
                & GNU_PROPERTY_AARCH64_FEATURE_1_GCS
                == 0
        {
            warnings.push(warning(
                file,
                "GCS is required by -z gcs, but this shared library lacks the necessary \
                 property note. The dynamic loader might not enable GCS or refuse to load \
                 the program unless all shared library dependencies have the GCS marking."
                    .into(),
            ));
        }
        let Some(object) = &file.object else {
            continue;
        };
        let properties = object.properties.unwrap_or_default();
        if gcs
            && properties.aarch64_feature_1_and.unwrap_or(0) & GNU_PROPERTY_AARCH64_FEATURE_1_GCS
                == 0
        {
            warnings.push(warning(
                file,
                "-z gcs: file does not have GNU_PROPERTY_AARCH64_FEATURE_1_GCS property".into(),
            ));
        }
        if let Some((bit, value, other)) = conflict
            && properties.riscv_feature_1_and.unwrap_or(0) & bit != 0
        {
            warnings.push(warning(
                file,
                format!(
                    "-z zicfilp={value}: file has conflicting property: \
                     GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_{other}"
                ),
            ));
        }
    }
    warnings
}

/// A regular x86 input can opt the entire link into indirect access.
/// Apply the same override as the output note before scanning relocations.
pub(super) fn indirect_extern_access<F: crate::elf::read::ElfFormat>(
    arch: Arch,
    files: &[ElfInput<'_, F>],
    options: &LinkOptions,
) -> bool {
    matches!(arch, Arch::I386 | Arch::X32 | Arch::X86_64)
        && options.x86.indirect_extern_access.unwrap_or_else(|| {
            files.iter().any(|file| {
                file.object
                    .as_ref()
                    .and_then(|object| object.properties?.needed_1)
                    .is_some_and(|bits| bits & GNU_PROPERTY_1_NEEDED_INDIRECT_EXTERN_ACCESS != 0)
                    && !is_package_note(file)
            })
        })
}

/// Merges the inputs' GNU properties into the output note, as GNU ld does:
///
/// - x86 feature bits (`FEATURE_1_AND`) are ANDed across inputs (an input
///   without the note has none), plus `-z ibt` and `-z shstk`;
/// - "needed" bits (`GNU_PROPERTY_1_NEEDED`, x86 `ISA_1_NEEDED` and
///   `FEATURE_2_NEEDED`) are ORed, plus the `-z x86-64-vN` level;
/// - "used" bits (x86 `ISA_1_USED` and `FEATURE_2_USED`) are ORed, but kept
///   only when every input has them.
///
/// Properties are written in type order; zero values are left out. Shared
/// libraries do not take part.
#[must_use]
pub fn plan_property_note<F: crate::elf::read::ElfFormat>(
    files: &[ElfInput<'_, F>],
    options: &LinkOptions,
) -> Option<Vec<u8>> {
    let arch = Arch::of_files(files);
    let aarch64 = arch == Some(Arch::AArch64);
    let mut needed_1 = 0u32;
    let mut isa_needed = 0u32;
    let mut feature_2_needed = 0u32;
    let mut isa_used: Option<u32> = None;
    let mut feature_2_used: Option<u32> = None;
    let mut all_used = (true, true);
    let mut any = false;
    for file in files {
        let Some(object) = &file.object else {
            continue;
        };
        if is_package_note(file) {
            continue;
        }
        any = true;
        let properties = object.properties.unwrap_or_default();
        needed_1 |= properties.needed_1.unwrap_or(0);
        isa_needed |= properties.x86_isa_1_needed.unwrap_or(0);
        feature_2_needed |= properties.x86_feature_2_needed.unwrap_or(0);
        match properties.x86_isa_1_used {
            Some(bits) => isa_used = Some(isa_used.unwrap_or(0) | bits),
            None => all_used.0 = false,
        }
        match properties.x86_feature_2_used {
            Some(bits) => feature_2_used = Some(feature_2_used.unwrap_or(0) | bits),
            None => all_used.1 = false,
        }
    }
    if !any {
        return None;
    }
    let features = input_features(files);
    if aarch64 {
        let features = aarch64_features(features, options);
        // AArch64 has one feature word; the x86 properties do not apply.
        let properties: Vec<(u32, u32)> = [
            (GNU_PROPERTY_1_NEEDED, needed_1),
            (GNU_PROPERTY_AARCH64_FEATURE_1_AND, features),
        ]
        .into_iter()
        .filter(|&(_, value)| value != 0)
        .collect();
        let pauth = files
            .iter()
            .find_map(|f| f.object.as_ref()?.aarch64_attributes.as_ref()?.pauth);
        return encode_property_note::<F::Endian>(
            &properties,
            options.memory_seal,
            F::WORD_SIZE,
            pauth,
        );
    }
    if matches!(arch, Some(Arch::RiscV64 | Arch::RiscV32)) {
        // Nor do they to RISC-V.
        let properties: Vec<(u32, u32)> = [
            (GNU_PROPERTY_1_NEEDED, needed_1),
            (
                crate::elf::read::consts::GNU_PROPERTY_RISCV_FEATURE_1_AND,
                riscv_features(files, options),
            ),
        ]
        .into_iter()
        .filter(|&(_, value)| value != 0)
        .collect();
        return encode_property_note::<F::Endian>(
            &properties,
            options.memory_seal,
            F::WORD_SIZE,
            None,
        );
    }
    if !matches!(arch, Some(Arch::I386 | Arch::X32 | Arch::X86_64)) {
        let needed = [(GNU_PROPERTY_1_NEEDED, needed_1)];
        return encode_property_note::<F::Endian>(
            if needed_1 == 0 { &[] } else { &needed },
            options.memory_seal,
            F::WORD_SIZE,
            None,
        );
    }
    if let Some(on) = options.x86.indirect_extern_access {
        if on {
            needed_1 |= GNU_PROPERTY_1_NEEDED_INDIRECT_EXTERN_ACCESS;
        } else {
            needed_1 &= !GNU_PROPERTY_1_NEEDED_INDIRECT_EXTERN_ACCESS;
        }
    }
    let mut features = features;
    if arch == Some(Arch::X86_64) {
        if options.x86.lam_u48 {
            features |= GNU_PROPERTY_X86_FEATURE_1_LAM_U48;
        }
        if options.x86.lam_u48 || options.x86.lam_u57 {
            features |= GNU_PROPERTY_X86_FEATURE_1_LAM_U57;
        }
    }
    if options.x86.ibt || options.x86.force_ibt {
        features |= GNU_PROPERTY_X86_FEATURE_1_IBT;
    }
    if options.x86.shstk {
        features |= GNU_PROPERTY_X86_FEATURE_1_SHSTK;
    }
    if options.x86.isa_level > 0 {
        isa_needed |= 1u32 << (options.x86.isa_level.saturating_sub(1).min(31));
    }
    let used = |merged: Option<u32>, all: bool| if all { merged.unwrap_or(0) } else { 0 };
    let properties: Vec<(u32, u32)> = [
        (GNU_PROPERTY_1_NEEDED, needed_1),
        (GNU_PROPERTY_X86_FEATURE_1_AND, features),
        (GNU_PROPERTY_X86_FEATURE_2_NEEDED, feature_2_needed),
        (GNU_PROPERTY_X86_ISA_1_NEEDED, isa_needed),
        (
            GNU_PROPERTY_X86_FEATURE_2_USED,
            used(feature_2_used, all_used.1),
        ),
        (GNU_PROPERTY_X86_ISA_1_USED, used(isa_used, all_used.0)),
    ]
    .into_iter()
    .filter(|&(_, value)| value != 0)
    .collect();
    encode_property_note::<F::Endian>(&properties, options.memory_seal, F::WORD_SIZE, None)
}

/// Encodes `.note.gnu.property` from `(type, value)` pairs, in type order,
/// in the output's byte order. Each property's data is padded to the
/// class's word size (`word`): 16 bytes a property in ELF64, 12 in ELF32.
/// `seal` adds the memory sealing property (`-z memory-seal`), which has no
/// data and sorts before all of them.
fn encode_property_note<E: crate::elf::read::Endian>(
    properties: &[(u32, u32)],
    seal: bool,
    word: usize,
    pauth: Option<super::read::note::PAuth>,
) -> Option<Vec<u8>> {
    if properties.is_empty() && !seal && pauth.is_none() {
        return None;
    }
    let entry = 8usize.saturating_add(4usize.next_multiple_of(word.max(1)));
    let sealed = if seal { 8 } else { 0 };
    let descsz = properties
        .len()
        .saturating_mul(entry)
        .saturating_add(sealed)
        .saturating_add(if pauth.is_some() { 24 } else { 0 });
    let descsz = u32::try_from(descsz).ok()?;
    let mut note = Vec::with_capacity(16usize.saturating_add(descsz as usize));
    note.extend_from_slice(&E::put_u32(4));
    note.extend_from_slice(&E::put_u32(descsz));
    note.extend_from_slice(&E::put_u32(NT_GNU_PROPERTY_TYPE_0));
    note.extend_from_slice(b"GNU\0");
    if seal {
        note.extend_from_slice(&E::put_u32(GNU_PROPERTY_MEMORY_SEAL));
        note.extend_from_slice(&E::put_u32(0));
    }
    for &(kind, value) in properties {
        note.extend_from_slice(&E::put_u32(kind));
        note.extend_from_slice(&E::put_u32(4));
        note.extend_from_slice(&E::put_u32(value));
        note.resize(note.len().next_multiple_of(word.max(1)), 0);
    }
    if let Some(info) = pauth {
        note.extend_from_slice(&E::put_u32(
            super::read::consts::GNU_PROPERTY_AARCH64_FEATURE_PAUTH,
        ));
        note.extend_from_slice(&E::put_u32(16));
        note.extend_from_slice(&E::put_u64(info.platform));
        note.extend_from_slice(&E::put_u64(info.version));
    }
    Some(note)
}

/// Plans `.interp`: the `--dynamic-linker` path, or the default.
#[must_use]
pub fn plan_interp(options: &LinkOptions, mode: Mode, arch: Arch) -> Option<Vec<u8>> {
    if !mode.interp {
        return None;
    }
    let mut path = options.dynamic_linker.as_ref().map_or_else(
        || arch.default_interpreter().as_bytes().to_vec(),
        |p| p.as_os_str().as_encoded_bytes().to_vec(),
    );
    path.push(0);
    Some(path)
}

/// Writes the header of a build-id note of `size` bytes into `out`, in the
/// output's byte order; the descriptor is filled in after the image is
/// complete.
pub fn write_build_id_header<E: crate::elf::read::Endian>(out: &mut [u8], size: u64) {
    let descsz = u32::try_from(size).unwrap_or(0);
    let header = [
        E::put_u32(4),
        E::put_u32(descsz),
        E::put_u32(NT_GNU_BUILD_ID),
        *b"GNU\0",
    ];
    for (chunk, bytes) in out.as_chunks_mut::<4>().0.iter_mut().zip(header) {
        chunk.copy_from_slice(&bytes);
    }
}
