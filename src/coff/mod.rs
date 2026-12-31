//! PE/COFF backend (Windows).
//!
//! Roadmap M7. Scope is in `docs/formats.md`: COFF objects, import
//! libraries (short and long), `.def` files, EXE and DLL output, base
//! relocations, SEH, MinGW auto-import, and resources.
//!
//! | Module | Role |
//! | --- | --- |
//! | [`read`] | Zero-copy readers for objects, import libraries, PE images, `.drectve` and `.def` (workstream W14) |
//! | [`options`] | The PE options [`LinkOptions`](crate::args::LinkOptions) does not carry yet |
//! | [`machine`] | What differs between x86-64, i386 and ARM64 images, and i386 symbol decoration |
//! | [`inputs`] | Search paths, objects and archives, and the resolution file list |
//! | [`object`] | A parsed object: sections, COMDAT groups and a flat symbol list |
//! | [`resolve`] | COFF symbol precedence and COMDAT selection |
//! | [`directives`] | `.drectve` directives the link acts on |
//! | [`edata`] | The export directory |
//! | [`implib`] | `--out-implib` and `--output-def` |
//! | [`imports`] | Short import libraries and directly linked DLLs |
//! | [`delay`] | Delay-loaded DLLs (`--delayload`) |
//! | [`gc`] | `--gc-sections` |
//! | [`icf`] | `--icf` |
//! | [`guard`] | The Control Flow Guard tables (`--guard-cf`) |
//! | [`layout`] | Output sections, grouped-section ordering, RVAs |
//! | [`script`] | Linker scripts: placement and addresses as a script says |
//! | [`defined`] | The symbols MinGW's C runtime expects the linker to define |
//! | [`reloc`] | Symbol addresses, relocation application, base relocations |
//! | [`arm64`] | ARM64 relocations and range-extension thunks |
//! | [`safeseh`] | The i386 SafeSEH handler table |
//! | [`symtab`] | The image's COFF symbol table |
//! | [`relocatable`] | `-r` |
//! | [`write`](mod@write) | Headers, section contents and the image checksum |
//! | [`link`](mod@link) | The driver |
//!
//! Machines: x86-64 and ARM64 (PE32+) and i386 (PE32), the emulations
//! `i386pep`, `arm64pe` and `i386pe`; [`machine`] lists what differs.
//! ARM64EC and ARM64X (lld's `arm64ecpe` and `arm64xpe`) are in [`ec`].
//! 32-bit ARM is refused.
//!
//! Not implemented yet: local symbols in the symbol table of an image.

pub mod arm64;
pub mod defined;
pub mod delay;
pub mod directives;
pub mod ec;
pub mod edata;
pub mod gc;
pub mod guard;
pub mod icf;
pub mod implib;
pub mod imports;
pub mod inputs;
pub mod layout;
pub mod link;
pub mod machine;
mod map;
pub mod object;
pub mod options;
pub mod read;
pub mod reloc;
pub mod relocatable;
pub mod resolve;
pub mod safeseh;
pub mod script;
pub mod symtab;
pub mod write;

pub(crate) use link::link;
pub use link::link_with;
pub use options::PeOptions;

use crate::target::Architecture;

use read::consts::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_ARMNT,
    IMAGE_FILE_MACHINE_I386,
};

/// The COFF `Machine` value for an architecture, if PE has one.
#[must_use]
pub fn machine_for(arch: Architecture) -> Option<u16> {
    Some(match arch {
        Architecture::X86 => IMAGE_FILE_MACHINE_I386,
        Architecture::X86_64 => IMAGE_FILE_MACHINE_AMD64,
        Architecture::Aarch64 => IMAGE_FILE_MACHINE_ARM64,
        Architecture::Arm => IMAGE_FILE_MACHINE_ARMNT,
        _ => return None,
    })
}
