//! Short import libraries and DLLs linked directly.
//!
//! MSVC-style import libraries hold [`ShortImport`] objects rather than real
//! COFF objects, and GNU `ld` also accepts a `.dll` on the command line and
//! imports whatever it exports. qld turns both into the *same* thing a GNU
//! `dlltool` import library holds: ordinary COFF objects whose `.idata$N`
//! sections build the import directory. Everything downstream — resolution,
//! grouped-section ordering, relocations — then treats them like any other
//! object, with no special case.
//!
//! The generated objects are registered in the link's [`FileTable`], so
//! their bytes live as long as the link and the names inside them can be
//! borrowed for the symbol table. Each import group produces `<id>h.o`
//! (the import directory entry), one `<id>s<NNNNN>.o` per import, and
//! `<id>t.o` (the terminators and the DLL name), named so that they sort in
//! that order. For ARM64EC the per-import object also holds the import's
//! entry in the auxiliary import address table (`.idata$9`), in the copy of
//! it (`.idata$a`), and the checker those point at, and
//! `<id>x<NNNNN>.o` and `<id>y<NNNNN>.o` hold the x86-64 and the ARM64EC
//! jump thunk. ([`EcImport`]; for x86-64 code `__imp_f` is the regular
//! table's entry, and for ARM64EC code the auxiliary one's, with
//! `__imp_aux_f` naming the regular one.) The halves of an ARM64X image
//! share one set of tables ([`Part`]), and `<id>z<NNNNN>.o` is the native
//! jump thunk. All are lazy: nothing is linked in unless the image refers
//! to one of the symbols.
//!
//! What a DLL given directly exports is the last choice for a symbol, after
//! every object and archive, and of several DLLs the last one goes first.
//! That is GNU `ld`'s order, which looks at the DLLs once all other inputs
//! are loaded. Their jump thunks are in `<id>x<NNNNN>.o` for every machine,
//! so that a program can define `f` and use `__imp_f`.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::hash::BuildHasher as _;
use std::sync::Arc;

use hashbrown::{HashMap, HashSet, HashTable};

use crate::error::{Error, Result};
use crate::input::FileTable;

use super::delay;
use super::implib::{self, EcImport, Import, ImportName, NativeImport};
use super::machine::{Machine, Names};
use super::read::consts::IMAGE_FILE_MACHINE_ARM64;
use super::read::{ExportTarget, PeImage, ShortImport};

/// The imports of one DLL, collected while the inputs are walked.
#[derive(Clone, Debug)]
pub struct DllGroup {
    /// The DLL name, as the import directory records it.
    pub dll: Vec<u8>,
    /// The input number the group takes, so its symbols keep the command
    /// line's precedence order.
    pub position: u32,
    /// The same for the imports of the DLL itself, if it is an input.
    pub direct_position: u32,
    /// The imports, in the order they were seen, without duplicates.
    pub imports: Vec<Import>,
    /// Those of the native half of an ARM64X image.
    pub native: Vec<Import>,
}

impl DllGroup {
    /// The `dlltool` identifier for the group: the DLL name with every
    /// character that is not alphanumeric replaced by `_`.
    #[must_use]
    pub fn id(&self) -> Vec<u8> {
        self.dll
            .iter()
            .map(|&byte| {
                if byte.is_ascii_alphanumeric() {
                    byte
                } else {
                    b'_'
                }
            })
            .collect()
    }
}

/// The import groups of a link, keyed by DLL name without regard to case, as
/// on Windows.
#[derive(Debug, Default)]
pub struct Groups {
    groups: Vec<DllGroup>,
    by_dll: HashMap<Vec<u8>, GroupIndex>,
}

/// Only the ordered vectors drive output. These tables store indices
/// into them so symbol names do not need a second allocation.
#[derive(Debug, Default)]
struct GroupIndex {
    group: usize,
    imports: HashTable<(u64, usize)>,
    native: HashTable<(u64, usize)>,
}

impl Groups {
    /// An empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether anything was collected.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// The groups, in the order their DLLs were first seen.
    #[must_use]
    pub fn groups(&self) -> &[DllGroup] {
        &self.groups
    }

    /// Records one import, creating the DLL's group if needed.
    ///
    /// `position` is used only when the group is created, so a DLL keeps the
    /// place of its first import.
    pub fn add(&mut self, dll: &[u8], position: u32, import: Import) {
        self.add_for(dll, position, import, false);
    }

    /// [`add`](Self::add), for the native half of an ARM64X image if
    /// `native`.
    fn add_for(&mut self, dll: &[u8], position: u32, import: Import, native: bool) {
        let index = self
            .by_dll
            .entry(dll.to_ascii_lowercase())
            .or_insert_with(|| {
                let group = self.groups.len();
                self.groups.push(DllGroup {
                    dll: dll.to_vec(),
                    position,
                    direct_position: u32::MAX,
                    imports: Vec::new(),
                    native: Vec::new(),
                });
                GroupIndex {
                    group,
                    ..GroupIndex::default()
                }
            });
        let Some(group) = self.groups.get_mut(index.group) else {
            return;
        };
        let (imports, seen) = if native {
            (&mut group.native, &mut index.native)
        } else {
            (&mut group.imports, &mut index.imports)
        };
        if import.direct && group.direct_position == u32::MAX {
            group.direct_position = u32::MAX.saturating_sub(position);
        }
        let hash = foldhash::fast::FixedState::with_seed(0x636f_6666).hash_one(&import.symbol);
        let found = seen.find(hash, |&(_, slot)| {
            imports
                .get(slot)
                .is_some_and(|item| item.symbol == import.symbol)
        });
        if let Some(existing) = found.and_then(|&(_, slot)| imports.get_mut(slot)) {
            // The import library's version goes before the DLL's own.
            if existing.direct && !import.direct {
                *existing = import;
            }
        } else {
            seen.insert_unique(hash, (hash, imports.len()), |&(h, _)| h);
            imports.push(import);
        }
    }

    /// Records the import a short import object describes, for an image of
    /// `machine`. ARM64EC import libraries name a function `#f`; the group
    /// keeps the plain name.
    pub fn add_short_import(&mut self, import: &ShortImport<'_>, position: u32, machine: Machine) {
        let native = machine.is_hybrid() && import.machine == IMAGE_FILE_MACHINE_ARM64;
        let plain = |name: &[u8]| {
            if machine.is_ec() && !native && import.defines_symbol_name() {
                super::ec::mangle::plain(name)
            } else {
                name.to_vec()
            }
        };
        let name = match import.import_name() {
            super::read::ImportName::Ordinal(ordinal) => ImportName::Ordinal(ordinal),
            super::read::ImportName::Name { hint, name } => ImportName::Name {
                hint,
                name: plain(name),
            },
        };
        self.add_for(
            import.dll_name,
            position,
            Import {
                symbol: plain(import.symbol_name),
                name,
                data: !import.defines_symbol_name(),
                direct: false,
            },
            native,
        );
    }

    /// Records every symbol a directly linked DLL exports.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Malformed`] if the export
    /// directory cannot be read.
    ///
    /// The DLL's export names are C names; the symbols the image refers to
    /// are decorated as `names` says. `native` says that they are for the
    /// native half of an ARM64X image.
    pub fn add_dll(
        &mut self,
        image: &PeImage<'_>,
        position: u32,
        fallback: &[u8],
        names: Names,
        native: bool,
    ) -> Result<()> {
        let Some(directory) = image.exports()? else {
            return Ok(());
        };
        let dll = if directory.dll_name.is_empty() {
            fallback
        } else {
            directory.dll_name
        };
        for export in directory.all()? {
            let Some(name) = export.name else {
                // An ordinal-only export.
                let ordinal = u16::try_from(export.ordinal).unwrap_or(0);
                self.add_for(
                    dll,
                    position,
                    Import {
                        symbol: format!("ordinal{ordinal}").into_bytes(),
                        name: ImportName::Ordinal(ordinal),
                        data: true,
                        direct: true,
                    },
                    native,
                );
                continue;
            };
            self.add_for(
                dll,
                position,
                Import {
                    symbol: names.decorate(name),
                    // The hint is the name's place in the DLL's own name
                    // table, as GNU ld takes it.
                    name: ImportName::Name {
                        hint: export.hint,
                        name: name.to_vec(),
                    },
                    // An export whose address is in a data section gets no
                    // thunk; a forwarder is always reached through one.
                    data: match export.target {
                        ExportTarget::Rva(rva) => image.is_data_rva(rva),
                        ExportTarget::Forwarder(_) => false,
                    },
                    direct: true,
                },
                native,
            );
        }
        Ok(())
    }
}

/// One generated object, ready to become a lazy link input.
#[derive(Debug)]
pub struct Generated {
    /// The file name, which also decides the grouped-section order.
    pub name: String,
    /// The object's bytes, registered in the file table.
    pub id: crate::ids::FileId,
    /// The symbols it defines, for the lazy name list.
    pub defines: Vec<Vec<u8>>,
    /// The input number the object takes.
    pub position: u32,
    /// Its ordinal within the group.
    pub ordinal: u32,
    /// Whether it is an object for the native half of an ARM64X image.
    pub native: bool,
    /// What it is of the tables of an ARM64X image.
    pub part: Option<Part>,
    /// What it is of the tables of a delay-loaded DLL.
    pub delay: Option<delay::Part>,
}

/// What a generated object holds of the import tables of an ARM64X image,
/// which both halves share: the entries for the native half alone come
/// first, then those for both, then those for the ARM64EC half alone.
#[derive(Clone, Debug)]
pub struct Part {
    /// The index of the DLL's group.
    pub group: usize,
    /// The DLL, in lowercase.
    pub dll: Vec<u8>,
    /// The symbol of the import in the native half.
    pub native: Option<Vec<u8>>,
    /// The symbol of the import in the ARM64EC half. An object with
    /// neither is the head, which holds the directory entry.
    pub ec: Option<Vec<u8>>,
}

/// The imports each half of an ARM64X image uses, by DLL and symbol. They
/// are known only once symbols are resolved, so the first attempt at the
/// link starts with none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Uses {
    /// Those of the native half.
    pub native: BTreeSet<(Vec<u8>, Vec<u8>)>,
    /// Those of the ARM64EC half.
    pub ec: BTreeSet<(Vec<u8>, Vec<u8>)>,
}

/// The entries of a group's tables: the import in the native half, in the
/// ARM64EC half, or in both, when they name the same export.
fn merge<'g>(group: &'g DllGroup, uses: &Uses) -> Vec<(Option<&'g Import>, Option<&'g Import>)> {
    // The loader's hint is not part of the exported name. Different
    // symbols in one half may import the same name or ordinal.
    #[derive(PartialEq, Eq, Hash)]
    enum Export<'a> {
        Name(&'a [u8]),
        Ordinal(u16),
    }
    fn export(import: &Import) -> Export<'_> {
        match &import.name {
            ImportName::Name { name, .. } => Export::Name(name),
            ImportName::Ordinal(n) => Export::Ordinal(*n),
        }
    }

    fn used<'a>(set: &'a BTreeSet<(Vec<u8>, Vec<u8>)>, dll: &[u8]) -> HashSet<&'a [u8]> {
        set.range((dll.to_vec(), Vec::new())..)
            .take_while(|(name, _)| name == dll)
            .map(|(_, symbol)| symbol.as_slice())
            .collect()
    }

    let dll = group.dll.to_ascii_lowercase();
    let native_used = used(&uses.native, &dll);
    let ec_used = used(&uses.ec, &dll);
    let mut natives = Vec::new();
    let mut both = Vec::new();
    let mut unused = Vec::new();
    let mut taken = vec![false; group.imports.len()];
    // Pop in original input order, matching the first available twin.
    let mut twins: HashMap<Export<'_>, Vec<usize>> = HashMap::new();
    for (i, ec) in group.imports.iter().enumerate().rev() {
        if ec_used.contains(ec.symbol.as_slice()) {
            twins.entry(export(ec)).or_default().push(i);
        }
    }
    for native in &group.native {
        if !native_used.contains(native.symbol.as_slice()) {
            unused.push((Some(native), None));
            continue;
        }
        if let Some(i) = twins.get_mut(&export(native)).and_then(Vec::pop)
            && let Some(ec) = group.imports.get(i)
            && let Some(slot) = taken.get_mut(i)
        {
            *slot = true;
            both.push((Some(native), Some(ec)));
        } else {
            natives.push((Some(native), None));
        }
    }
    let mut ecs = Vec::new();
    for (ec, taken) in group.imports.iter().zip(taken) {
        if taken {
            continue;
        }
        if ec_used.contains(ec.symbol.as_slice()) {
            ecs.push((None, Some(ec)));
        } else {
            unused.push((None, Some(ec)));
        }
    }
    natives.append(&mut both);
    natives.append(&mut ecs);
    natives.append(&mut unused);
    natives
}

/// Generates the COFF objects for every group and registers them in `table`.
///
/// # Errors
///
/// Returns [`Error::Limit`] if an object does not fit the COFF format, and
/// any error from registering the bytes. `uses` matters to ARM64X images
/// only. The DLLs in `delay_load` get the objects of [`super::delay`].
pub fn generate(
    table: &FileTable,
    groups: &Groups,
    machine: u16,
    uses: &Uses,
    delay_load: &[Vec<u8>],
) -> Result<Vec<Generated>> {
    let mut out = Vec::new();
    for (number, group) in groups.groups().iter().enumerate() {
        let id = group.id();
        let text = String::from_utf8_lossy(&id).into_owned();
        let head_symbol = [b"_head_".as_slice(), &id].concat();
        let iname_symbol = [b"__".as_slice(), &id, b"_iname"].concat();
        if delay::is_delayed(delay_load, &group.dll) {
            delayed(table, group, machine, &iname_symbol, &mut out)?;
            continue;
        }
        let hybrid = Machine::or_default(machine).is_hybrid();
        let part = |native, ec| {
            hybrid.then(|| Part {
                group: number,
                dll: group.dll.to_ascii_lowercase(),
                native,
                ec,
            })
        };
        let mut ordinal = 0u32;
        let mut push = |name: String,
                        bytes: Vec<u8>,
                        defines: Vec<Vec<u8>>,
                        part: Option<Part>,
                        direct: bool,
                        out: &mut Vec<Generated>|
         -> Result<()> {
            let native =
                hybrid && bytes.first_chunk::<2>() == Some(&IMAGE_FILE_MACHINE_ARM64.to_le_bytes());
            let file = table.add_bytes(name.clone(), Arc::from(bytes))?;
            out.push(Generated {
                name,
                id: file,
                defines,
                position: if direct {
                    group.direct_position
                } else {
                    group.position
                },
                ordinal,
                native,
                part,
                delay: None,
            });
            ordinal = ordinal.saturating_add(1);
            Ok(())
        };
        push(
            format!("{text}h.o"),
            implib::head(machine, &head_symbol, &iname_symbol)?,
            vec![head_symbol.clone()],
            part(None, None),
            false,
            &mut out,
        )?;
        let entries = if hybrid {
            merge(group, uses)
        } else {
            group.imports.iter().map(|ec| (None, Some(ec))).collect()
        };
        for (index, (native, import)) in entries.into_iter().enumerate() {
            let symbol = |import: Option<&Import>| import.map(|import| import.symbol.clone());
            let part = part(symbol(native), symbol(import));
            if let Some(native) = native {
                if let Some(bytes) = NativeImport::thunk(native)? {
                    let defines = vec![native.symbol.clone()];
                    let name = format!("{text}z{index:05}.o");
                    push(name, bytes, defines, None, native.direct, &mut out)?;
                }
                if import.is_none() {
                    let made = NativeImport::new(native, &head_symbol)?;
                    let defines = NativeImport::defines(native);
                    let name = format!("{text}s{index:05}.o");
                    push(name, made.tables, defines, part, native.direct, &mut out)?;
                    continue;
                }
            }
            let Some(import) = import else {
                continue;
            };
            if Machine::or_default(machine).is_ec() {
                let made = EcImport::new(import, native, &head_symbol)?;
                push(
                    format!("{text}s{index:05}.o"),
                    made.tables,
                    EcImport::defines(import, native),
                    part,
                    import.direct,
                    &mut out,
                )?;
                if let Some(bytes) = made.x64_thunk {
                    let defines = vec![import.symbol.clone()];
                    let name = format!("{text}x{index:05}.o");
                    push(name, bytes, defines, None, import.direct, &mut out)?;
                }
                if let Some(bytes) = made.ec_thunk {
                    let defines = super::ec::mangle::mangle(&import.symbol);
                    let defines = defines.into_iter().collect();
                    let name = format!("{text}y{index:05}.o");
                    push(name, bytes, defines, None, import.direct, &mut out)?;
                }
                continue;
            }
            if import.direct && !import.data {
                let bytes = implib::import_thunk(machine, import)?;
                let defines = vec![import.symbol.clone()];
                let name = format!("{text}x{index:05}.o");
                push(name, bytes, defines, None, true, &mut out)?;
            }
            let tables = Import {
                data: import.data || import.direct,
                ..import.clone()
            };
            push(
                format!("{text}s{index:05}.o"),
                implib::import_member(machine, &tables, &head_symbol)?,
                tables.defines(),
                None,
                import.direct,
                &mut out,
            )?;
        }
        push(
            format!("{text}t.o"),
            implib::tail(machine, &iname_symbol, &group.dll)?,
            vec![iname_symbol],
            None,
            false,
            &mut out,
        )?;
    }
    Ok(out)
}

/// Generates the objects of a delay-loaded DLL.
fn delayed(
    table: &FileTable,
    group: &DllGroup,
    machine: u16,
    iname_symbol: &[u8],
    out: &mut Vec<Generated>,
) -> Result<()> {
    let id = group.id();
    let text = String::from_utf8_lossy(&id).into_owned();
    let mut ordinal = 0u32;
    let mut push = |name: String,
                    bytes: Vec<u8>,
                    defines: Vec<Vec<u8>>,
                    data: Option<Vec<u8>>,
                    direct: bool|
     -> Result<()> {
        let file = table.add_bytes(name.clone(), Arc::from(bytes))?;
        out.push(Generated {
            name,
            id: file,
            defines,
            position: if direct {
                group.direct_position
            } else {
                group.position
            },
            ordinal,
            native: false,
            part: None,
            delay: Some(delay::Part {
                dll: group.dll.to_ascii_lowercase(),
                data,
            }),
        });
        ordinal = ordinal.saturating_add(1);
        Ok(())
    };
    let defines = vec![delay::tail_merge_symbol(&id)];
    let bytes = delay::head(machine, &id, iname_symbol)?;
    push(format!("{text}h.o"), bytes, defines, None, false)?;
    for (index, import) in group.imports.iter().enumerate() {
        // As for other DLLs, `f` is apart if it is an export of a DLL given
        // directly.
        if import.direct && !import.data {
            let bytes = implib::import_thunk(machine, import)?;
            let defines = vec![import.symbol.clone()];
            push(format!("{text}x{index:05}.o"), bytes, defines, None, true)?;
        }
        let tables = Import {
            data: import.data || import.direct,
            ..import.clone()
        };
        push(
            format!("{text}s{index:05}.o"),
            delay::member(machine, &id, &tables)?,
            tables.defines(),
            import.data.then(|| import.symbol.clone()),
            import.direct,
        )?;
    }
    let bytes = delay::tail(machine, iname_symbol, &group.dll)?;
    let defines = vec![iname_symbol.to_vec()];
    push(format!("{text}t.o"), bytes, defines, None, false)
}

/// Rejects an import group for a machine qld cannot write import thunks for.
///
/// # Errors
///
/// Returns [`Error::Unimplemented`] for anything but x86-64, i386, ARM64,
/// ARM64EC and ARM64X.
pub fn check_machine(machine: u16) -> Result<()> {
    if super::implib::supported_machine(machine) {
        return Ok(());
    }
    Err(Error::Unimplemented(format!(
        "short import libraries for machine {machine:#x}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn import(symbol: &[u8]) -> Import {
        Import {
            symbol: symbol.to_vec(),
            name: ImportName::Name {
                hint: 0,
                name: symbol.to_vec(),
            },
            data: false,
            direct: false,
        }
    }

    #[test]
    fn groups_are_keyed_without_regard_to_case_and_keep_their_place() {
        let mut groups = Groups::new();
        groups.add(b"KERNEL32.dll", 3, import(b"Sleep"));
        groups.add(b"kernel32.DLL", 9, import(b"GetLastError"));
        groups.add(b"USER32.dll", 4, import(b"MessageBoxA"));
        groups.add(b"KERNEL32.dll", 9, import(b"Sleep"));
        let names: Vec<&[u8]> = groups.groups().iter().map(|g| g.dll.as_slice()).collect();
        assert_eq!(names, [&b"KERNEL32.dll"[..], b"USER32.dll"]);
        assert_eq!(groups.groups()[0].position, 3, "the first sighting wins");
        assert_eq!(groups.groups()[0].imports.len(), 2, "duplicates are folded");
        assert_eq!(groups.groups()[0].id(), b"KERNEL32_dll");
    }

    #[test]
    fn hybrid_twins_ignore_hints_and_match_in_input_order() {
        let mut groups = Groups::new();
        let mut uses = Uses::default();
        for native in [true, false] {
            for i in 0..5u16 {
                let symbol = format!("{}-{i}", if native { "native" } else { "ec" }).into_bytes();
                let name = if i == 3 {
                    ImportName::Ordinal(3)
                } else {
                    ImportName::Name {
                        hint: i.wrapping_add(u16::from(native)),
                        name: b"same".to_vec(),
                    }
                };
                if i != u16::from(native) {
                    let set = if native {
                        &mut uses.native
                    } else {
                        &mut uses.ec
                    };
                    set.insert((b"test.dll".to_vec(), symbol.clone()));
                }
                let item = Import {
                    name,
                    ..import(&symbol)
                };
                groups.add_for(b"Test.dll", 1, item.clone(), native);
                groups.add_for(b"TEST.DLL", 2, item, native);
            }
        }
        let group = groups.groups().first().unwrap();
        let pairs = merge(group, &uses);
        let name = |i: &Import| String::from_utf8_lossy(&i.symbol).into_owned();
        let merged: Vec<_> = pairs
            .into_iter()
            .map(|(a, b)| {
                (
                    a.map(name).unwrap_or_default(),
                    b.map(name).unwrap_or_default(),
                )
            })
            .collect();
        let expected = [
            ("native-0", "ec-1"),
            ("native-2", "ec-2"),
            ("native-3", "ec-3"),
            ("native-4", "ec-4"),
            ("native-1", ""),
            ("", "ec-0"),
        ];
        assert_eq!(merged, expected.map(|(a, b)| (a.to_owned(), b.to_owned())));
    }

    #[test]
    fn exports_of_a_dll_come_after_import_libraries() {
        let direct = |symbol: &[u8]| Import {
            direct: true,
            ..import(symbol)
        };
        let mut groups = Groups::new();
        groups.add(b"a.dll", 1, direct(b"one"));
        groups.add(b"a.dll", 1, direct(b"two"));
        groups.add(b"b.dll", 2, direct(b"one"));
        groups.add(b"a.dll", 3, import(b"two"));
        use super::super::read::consts::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64};
        for machine in [IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64] {
            let table = FileTable::new();
            let generated = generate(&table, &groups, machine, &Uses::default(), &[]).unwrap();
            let who = |symbol: &[u8]| {
                generated
                    .iter()
                    .filter(|item| item.defines.iter().any(|name| name == symbol))
                    .min_by_key(|item| (item.position, item.ordinal))
                    .map(|item| (item.name.as_str(), item.defines.len()))
            };
            assert_eq!(who(b"one"), Some(("b_dllx00000.o", 1)));
            assert_eq!(who(b"__imp_one"), Some(("b_dlls00000.o", 1)));
            assert_eq!(who(b"two"), Some(("a_dlls00001.o", 2)));
        }
    }

    #[test]
    fn generated_objects_sort_head_then_imports_then_tail() {
        let mut groups = Groups::new();
        groups.add(b"a.dll", 1, import(b"one"));
        groups.add(b"a.dll", 1, import(b"two"));
        let table = FileTable::new();
        let generated = generate(
            &table,
            &groups,
            super::super::read::consts::IMAGE_FILE_MACHINE_AMD64,
            &Uses::default(),
            &[],
        )
        .unwrap();
        let names: Vec<&str> = generated.iter().map(|item| item.name.as_str()).collect();
        assert_eq!(
            names,
            ["a_dllh.o", "a_dlls00000.o", "a_dlls00001.o", "a_dllt.o"]
        );
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted);
        assert_eq!(
            generated[1].defines,
            vec![b"__imp_one".to_vec(), b"one".to_vec()]
        );
        // Every generated object must parse as an ordinary COFF object.
        for item in &generated {
            let data = table.get(item.id).expect("registered").data();
            super::super::read::CoffObject::parse(
                data,
                super::super::read::Source::new(std::path::Path::new(&item.name)),
            )
            .unwrap();
        }
    }
}
