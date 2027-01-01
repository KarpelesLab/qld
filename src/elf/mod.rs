//! ELF backend: parsing, resolution rules, layout and relocations.
//!
//! See `docs/formats.md`.
//!
//! # Submodules
//!
//! In pipeline order (stage numbers from `docs/architecture.md`):
//!
//! | Module | Role |
//! | --- | --- |
//! | [`read`] | Zero-copy parsing of objects and shared objects |
//! | [`link`](mod@link) | The driver: sequences the stages below |
//! | [`inputs`] | 2–3: `-l` search, archives with lazy members, shared objects, input scripts, target inference |
//! | [`target`](mod@target) | The target without `-m`: from the first ELF, GCC LTO or bitcode input, else the host |
//! | [`object`] | 4: per-object symbols for resolution, section classes, merge splitting, COMDAT groups, notes |
//! | [`dso`] | 4–5: shared object symbols, `DT_NEEDED` and `--as-needed`, undefined symbols of shared libraries |
//! | [`resolve`] | 5: ELF precedence rules, COMDAT group claims during resolution rounds, duplicate symbol diagnostics |
//! | [`lto`] | 5: LTO: IR inputs claimed through plugins, resolutions reported, resolution rerun with the generated objects |
//! | [`xref`] | 5: `-y`/`--trace-symbol`, `--warn-common` and the `--cref` table |
//! | [`export`] | 5: output mode, merged visibility, exports, preemptibility, version scripts |
//! | [`sections`] | Dense input section numbering, liveness and the ICF fold map |
//! | [`refs`] | Relocation targets: from a symbol index in a file to its definition |
//! | [`rules`] | GNU ld's default layout as data (a `SECTIONS` script can replace it) |
//! | [`place`] | 10a: output section assignment and orphan placement |
//! | [`script_layout`] | Linker-script-driven placement, address assignment and segments |
//! | [`binary_input`] | `-b binary` inputs wrapped as objects |
//! | [`default_script`] | `--verbose`: the built-in layout written as a linker script |
//! | [`defined`] | Linker-defined symbols (`_end`, `_DYNAMIC`, `__start_SEC`, `--defsym`, …) |
//! | [`absolute`] | Which assigned symbols are numbers rather than addresses, before the relocation scan |
//! | [`ehframe`] | `.eh_frame` records: GC edges, FDE liveness, CIE deduplication |
//! | [`gc`] | 7: `--gc-sections` graph and roots, `--print-gc-sections`, `--why-live` |
//! | [`reloc`] | 6, 11: per-relocation decisions shared by the scan and the writer |
//! | [`scan`] | 6: relocation scan: symbol needs, dynamic relocation counts, undefined symbols |
//! | [`common`] | Common symbol allocation |
//! | [`tls_mismatch`] | 5: references and definitions that disagree on `STT_TLS` |
//! | [`merge`] | 8: merged sections through [`crate::passes::merge`] |
//! | [`icf`] | 8: `--icf` through [`crate::passes::icf`] |
//! | [`synth`] | 9: GOT, PLT, copy relocations, `.interp`, build-id and property notes, `.comment` |
//! | [`dynsym`] | 9: `.dynsym`, `.dynstr`, hash tables, symbol versions, `.dynamic` |
//! | [`ordering`] | 10: `--symbol-ordering-file` and `--call-graph-profile-sort` priorities |
//! | [`symtab`] | `.symtab` and `.strtab` planning and writing |
//! | [`layout`] | 10: output section contents, segments (RELRO included), addresses |
//! | [`values`] | Symbol, section, GOT and PLT addresses after layout |
//! | [`separate_debug`] | `--separate-debug-file`: the stripped output, the debug file, `.gnu_debuglink` |
//! | [`write`](mod@write) | 11: parallel chunked writing, relocation in place, `.rela.dyn`, `.eh_frame_hdr` |
//! | [`emit`] | `--emit-relocs`: input relocations rewritten into `.rela` trailers |
//! | [`depfile`] | `--dependency-file` and `--trace` |
//! | [`map`] | `-Map` and `-M`, and where the `--cref` table goes |
//! | [`rawout`] | `--oformat binary`, `ihex` and `srec` images |
//! | [`relocatable`] | 10–11 for `-r`: combined sections, groups, symbol table and rewritten relocations |
//! | [`arch`] | Per-architecture relocation classification, relaxation, thunks and PLT encodings |
//!
//! # Scope
//!
//! Static and dynamic executables, PIEs, static PIEs, shared objects and
//! relocatable output for the architectures of [`arch::Arch`]. What qld does
//! not support is an [`Error::Unimplemented`](crate::Error::Unimplemented).
//!
//! GOT and PLT entries are owned by global symbols or local (file, symbol)
//! pairs and planned from the [`SymbolFlags`](crate::symbols::SymbolFlags)
//! the scan sets; synthetic sections are a closed list the rules place like
//! input sections; and the layout rules are data.
//!
//! # Threads
//!
//! Without `--threads`, the inputs are mapped in a pool of at most 16
//! threads, and the link runs in a pool of one thread per 4 MiB of input (at
//! most 16): small links are faster on few threads, and rayon's global pool
//! (a thread per core) is never started. Results never depend on the thread
//! count; fixtures check this byte for byte.

pub mod absolute;
mod addends;
pub mod arch;
mod backrefs;
pub mod binary_input;
pub mod common;
pub mod default_script;
pub mod defined;
pub use crate::output::depfile;
pub mod dso;
pub mod dynsym;
pub mod ehframe;
pub mod emit;
pub mod export;
pub mod gc;
pub mod icf;
pub mod inputs;
mod just_symbols;
pub mod landing_pads;
pub mod layout;
pub mod link;
mod local_names;
pub mod lto;
pub mod map;
pub mod merge;
pub mod object;
pub mod ordering;
pub mod place;
mod positions;
pub mod rawout;
pub mod read;
pub mod refs;
pub mod reloc;
pub mod relocatable;
mod reports;
pub mod resolve;
pub mod rules;
pub mod scan;
pub mod script_layout;
pub mod sections;
pub mod separate_debug;
pub mod symtab;
pub mod synth;
pub mod target;
pub mod tls_mismatch;
pub mod values;
pub mod write;
pub mod xref;

pub(crate) use link::link;
